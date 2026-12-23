"""Client HTTP unique. Les modules n'ont aucun autre moyen de contacter la cible.

Chaque envoi, redirections comprises, passe par les mêmes contrôles dans cet ordre :
méthode autorisée, périmètre, budget, débit, puis journal.
"""

from __future__ import annotations

import json
import os
import socket
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin

import requests
import urllib3

from webhawk import USER_AGENT
from webhawk.auth import Account
from webhawk.redact import redact_text, redact_url
from webhawk.scope import OutOfScope, Scope

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_REDIRECTS = 5
MAX_BODY = 2_000_000


class RequestFailed(Exception):
    """La cible n'a pas répondu correctement (réseau, TLS, délai)."""


class BudgetExhausted(Exception):
    """Le nombre maximal de requêtes est atteint : le scan doit s'arrêter."""


class MethodNotAllowed(Exception):
    """Méthode qui modifie des données, sans l'option qui l'autorise."""


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: Mapping[str, str]
    text: str
    elapsed: float = 0.0
    truncated: bool = False
    blocked_redirect: str = ""
    simulated: bool = False
    # En-têtes Set-Cookie un par un : requests les fusionne avec des virgules.
    set_cookies: tuple[str, ...] = ()

    @property
    def content_type(self) -> str:
        return self.headers.get("Content-Type", "").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return self.content_type in ("text/html", "application/xhtml+xml")


@dataclass
class RequestLog:
    """Journal JSON Lines de toutes les requêtes, envoyées ou refusées."""

    path: Path | None = None
    append: bool = False
    counts: Counter[str] = field(default_factory=Counter)

    def __post_init__(self) -> None:
        self._file = None
        if self.path:
            mode = os.O_APPEND if self.append else os.O_TRUNC
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | mode, 0o600)
            self._file = os.fdopen(fd, "w", encoding="utf-8")

    def write(self, outcome: str, **entry: object) -> None:
        self.counts[outcome] += 1
        if self._file:
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            line = {"time": stamp, "outcome": outcome, **entry}
            self._file.write(json.dumps(line, ensure_ascii=False) + "\n")
            self._file.flush()

    def close(self) -> None:
        if self._file:
            self._file.close()
            self._file = None


class Client:
    def __init__(
        self,
        scope: Scope,
        *,
        log: RequestLog | None = None,
        allow_forms: bool = False,
        verify_tls: bool = True,
        dry_run: bool = False,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        accounts: tuple[Account, ...] | list[Account] = (),
        json_endpoints: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.scope = scope
        self.log = log or RequestLog()
        self.allow_forms = allow_forms
        self.verify_tls = verify_tls
        self.dry_run = dry_run
        self.module = ""
        self.used = 0
        self._clock, self._sleep = clock, sleep
        self._next_slot = 0.0
        # Le premier compte est l'identité par défaut ; sans compte, le scan est anonyme.
        self.accounts = tuple(accounts)
        # Points d'entrée IA ou MCP déclarés par l'utilisateur : seuls à recevoir du JSON en POST.
        self.json_endpoints = frozenset(json_endpoints)
        # Une session par identité : les cookies reçus par un compte ne passent jamais à un autre.
        self._sessions: dict[str, requests.Session] = {}
        self._session = self._session_for(self.accounts[0] if self.accounts else None)
        if not verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _session_for(self, account: Account | None) -> requests.Session:
        key = account.name if account else ""
        if key not in self._sessions:
            session = requests.Session()
            session.headers["User-Agent"] = USER_AGENT
            # Sans ceci, requests enverrait à la cible les identifiants du fichier ~/.netrc.
            session.auth = lambda request: request
            if account:
                session.headers.update(dict(account.headers))
                # Dans le pot de cookies, pas dans un en-tête : les cookies que le serveur
                # renvoie ensuite (session prolongée) s'y ajoutent au lieu d'être ignorés.
                for name, value in account.cookies:
                    session.cookies.set(name, value)
            self._sessions[key] = session
        return self._sessions[key]

    def post_json(
        self, url: str, payload: object, headers: Mapping[str, str] | None = None
    ) -> Response:
        """POST JSON vers un point d'entrée déclaré (fichier --ai). Sans redirection suivie."""
        if url not in self.json_endpoints:
            self._log("blocked_method", "POST", url)
            raise MethodNotAllowed("POST JSON réservé aux points d'entrée du fichier --ai")
        return self._send("POST", url, None, self._session, headers, json_body=payload)

    def get(self, url: str, **kwargs) -> Response:
        return self.request("GET", url, **kwargs)

    def request(
        self,
        method: str,
        url: str,
        *,
        data: list[tuple[str, str]] | None = None,
        follow: bool = True,
        headers: Mapping[str, str] | None = None,
        account: Account | None | object = ...,
    ) -> Response:
        """`account` : un compte, None pour une requête anonyme, rien pour l'identité par défaut."""
        method = method.upper()
        session = self._session if account is ... else self._session_for(account)
        for _ in range(MAX_REDIRECTS + 1):
            response = self._send(method, url, data, session, headers)
            location = response.headers.get("Location")
            if not follow or not location or response.status not in (301, 302, 303, 307, 308):
                return response
            target = urljoin(url, location)
            try:
                self.scope.check_url(target)
            except OutOfScope as exc:
                self._log("blocked_redirect", method, target, reason=str(exc))
                return Response(**{**response.__dict__, "blocked_redirect": target})
            if response.status not in (307, 308) and method != "HEAD":
                method, data = "GET", None
            url = target
        raise RequestFailed("trop de redirections")

    def tcp_open(self, host: str, port: int) -> bool:
        """Teste une connexion TCP, sans envoyer de données."""
        url = f"tcp://{host}:{port}"
        try:
            self.scope.check_port_scan(host)
        except OutOfScope as exc:
            self._log("blocked_scope", "CONNECT", url, reason=str(exc))
            raise
        self._spend("CONNECT", url)
        if self.dry_run:
            self._log("dry_run", "CONNECT", url)
            return False
        self._wait()
        try:
            timeout = min(3, self.scope.limits.timeout_seconds)
            with socket.create_connection((host, port), timeout=timeout):
                opened = True
        except OSError:
            opened = False
        self._log("sent", "CONNECT", url, status="open" if opened else "closed")
        return opened

    def close(self) -> None:
        for session in self._sessions.values():
            session.close()
        self.log.close()

    def _send(
        self,
        method: str,
        url: str,
        data: list[tuple[str, str]] | None,
        session: requests.Session,
        headers: Mapping[str, str] | None = None,
        json_body: object = None,
    ) -> Response:
        declared = json_body is not None and url in self.json_endpoints
        if method not in READ_METHODS and not (method == "POST" and (self.allow_forms or declared)):
            self._log("blocked_method", method, url)
            raise MethodNotAllowed(f"{method} refusé sans --allow-forms")
        # On valide l'URL telle que requests l'enverra réellement, pas sa version brute.
        try:
            prepared = session.prepare_request(
                requests.Request(
                    method, url, data=data, json=json_body, headers=dict(headers or {})
                )
            )
        except (requests.RequestException, ValueError) as exc:
            self._log("blocked_scope", method, url, reason="URL invalide")
            raise OutOfScope(f"URL invalide : {exc}") from exc
        try:
            self.scope.check_url(url)
            self.scope.check_url(prepared.url)
        except OutOfScope as exc:
            self._log("blocked_scope", method, url, reason=str(exc))
            raise
        self._spend(method, url)
        if self.dry_run:
            self._log("dry_run", method, url)
            return Response(url, 0, {}, "", simulated=True)
        self._wait()

        start = self._clock()
        try:
            settings = session.merge_environment_settings(
                prepared.url, {}, True, self.verify_tls, None
            )
            with session.send(
                prepared,
                timeout=self.scope.limits.timeout_seconds,
                allow_redirects=False,
                **settings,
            ) as raw:
                body, truncated = self._read(raw, start)
                headers = raw.headers
                status = raw.status_code
                getlist = getattr(raw.raw.headers, "getlist", None)
                set_cookies = tuple(getlist("Set-Cookie")) if getlist else ()
                encoding = raw.encoding or "utf-8"
        except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as exc:
            reason = redact_text(f"{type(exc).__name__}: {exc}")[:300]
            self._log("failed", method, url, reason=reason)
            raise RequestFailed(reason) from exc
        elapsed = self._clock() - start
        self._log("sent", method, url, status=status, ms=round(elapsed * 1000), bytes=len(body))
        try:
            text = body.decode(encoding, errors="replace")
        except LookupError:
            text = body.decode("utf-8", errors="replace")
        return Response(url, status, headers, text, elapsed, truncated, set_cookies=set_cookies)

    def _read(self, raw: requests.Response, start: float) -> tuple[bytes, bool]:
        """Lit au plus MAX_BODY octets et borne la durée totale, pas seulement chaque lecture."""
        body = bytearray()
        deadline = start + 3 * self.scope.limits.timeout_seconds
        for chunk in raw.iter_content(16_384):
            body += chunk
            if len(body) > MAX_BODY:
                return bytes(body[:MAX_BODY]), True
            if self._clock() > deadline:
                return bytes(body), True
        return bytes(body), False

    def _spend(self, method: str, url: str) -> None:
        if self.used >= self.scope.limits.max_requests:
            self._log("blocked_budget", method, url)
            raise BudgetExhausted(f"budget de {self.scope.limits.max_requests} requêtes atteint")
        self.used += 1

    def _wait(self) -> None:
        now = self._clock()
        if now < self._next_slot:
            self._sleep(self._next_slot - now)
            now = self._next_slot
        self._next_slot = now + 1 / self.scope.limits.requests_per_second

    def _log(self, outcome: str, method: str, url: str, **extra: object) -> None:
        self.log.write(outcome, module=self.module, method=method, url=redact_url(url), **extra)
