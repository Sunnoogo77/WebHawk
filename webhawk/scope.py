"""Périmètre autorisé. Rien n'est envoyé vers une adresse que ce fichier n'autorise pas."""

from __future__ import annotations

import datetime as dt
import re
import tomllib
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import unquote, urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}

# Un simple GET sur ces chemins peut déconnecter l'auditeur ou modifier des données.
RISKY_PATH = re.compile(
    r"(?:^|[/_.=-])(?:log-?_?out|sign-?_?out|log-?_?off|delete|remove|destroy|unsubscribe"
    r"|deactivate|revoke|reset|purge|supprimer|deconnexion|change-?_?password)(?:$|[/_.?&=-])",
    re.IGNORECASE,
)

TEMPLATE = """\
# Périmètre d'audit WebHawk. Ce fichier est obligatoire.

[authorization]
# Référence de l'autorisation écrite du propriétaire (contrat, e-mail, bon de commande).
reference = ""
authorized_by = ""
# Fin de validité. Après cette date, WebHawk refuse de démarrer.
valid_until = {valid_until}
# Mettre true pour confirmer avoir lu DISCLAIMER.md, avoir l'autorisation écrite
# et assumer l'entière responsabilité de l'utilisation de l'outil.
accept_responsibility = false

[scope]
# "app.exemple.fr"        ports 80 et 443 de cet hôte
# "app.exemple.fr:8443"   ce port uniquement
# "*.exemple.fr"          les sous-domaines, mais pas exemple.fr lui-même
domains = ["{domain}"]
# Chemins à ne jamais demander. "*" remplace n'importe quelle suite de caractères.
exclude = ["/admin/billing/*"]
# Refuse aussi les chemins risqués connus (logout, delete, reset...).
exclude_risky_paths = true
# Autorise le module "ports" à tester d'autres ports des hôtes ci-dessus.
port_scan = false

[limits]
requests_per_second = 5
max_requests = 2000
timeout_seconds = 10
"""


class ScopeError(ValueError):
    """Fichier de périmètre absent, incomplet ou invalide."""


class OutOfScope(Exception):
    """Requête refusée parce qu'elle sort du périmètre."""


@dataclass(frozen=True)
class HostRule:
    host: str
    port: int | None = None

    @classmethod
    def parse(cls, raw: object) -> HostRule:
        if not isinstance(raw, str) or not raw.strip():
            raise ScopeError(f"Domaine invalide : {raw!r}")
        text = raw.strip().lower()
        if "://" in text or "/" in text or "@" in text:
            raise ScopeError(f"Écrire un domaine seul, sans http:// ni chemin : {raw!r}")
        try:
            parts = urlsplit("//" + text)
            host, port = parts.hostname or "", parts.port
        except ValueError as exc:
            raise ScopeError(f"Domaine invalide : {raw!r}") from exc
        host = normalize_host(host)
        base = host.removeprefix("*.")
        if not base or "*" in base:
            raise ScopeError(f"Seul un « *. » au début est accepté : {raw!r}")
        if host.startswith("*.") and "." not in base:
            raise ScopeError(f"Domaine trop large : {raw!r}")
        return cls(host, port)

    def matches_host(self, host: str) -> bool:
        if self.host.startswith("*."):
            return host.endswith(self.host[1:]) and len(host) > len(self.host) - 1
        return host == self.host

    def matches(self, host: str, port: int) -> bool:
        ports = (self.port,) if self.port else (80, 443)
        return self.matches_host(host) and port in ports


@dataclass(frozen=True)
class Limits:
    requests_per_second: float = 5
    max_requests: int = 2000
    timeout_seconds: float = 10


@dataclass(frozen=True)
class Scope:
    reference: str
    authorized_by: str
    domains: tuple[HostRule, ...]
    valid_until: dt.date
    exclude: tuple[str, ...] = ()
    exclude_risky_paths: bool = True
    port_scan: bool = False
    limits: Limits = field(default_factory=Limits)

    def check_url(self, url: str) -> None:
        """Lève OutOfScope si l'URL n'est pas explicitement autorisée."""
        # Les navigateurs et urllib3 n'interprètent pas toujours ces caractères pareil :
        # dans le doute, on refuse au lieu de deviner l'hôte réellement contacté.
        if re.search(r"[\s\\\x00-\x1f\x7f]", url):
            raise OutOfScope("URL ambiguë (espace, antislash ou caractère de contrôle)")
        try:
            parts = urlsplit(url)
            port = parts.port or DEFAULT_PORTS.get(parts.scheme, 0)
            host = normalize_host(parts.hostname or "")
        except (ValueError, ScopeError) as exc:
            raise OutOfScope(f"URL invalide : {exc}") from exc
        if parts.scheme not in DEFAULT_PORTS:
            raise OutOfScope(f"protocole non autorisé : {parts.scheme or 'absent'}")
        if parts.username is not None or parts.password is not None:
            raise OutOfScope("identifiants interdits dans l'URL")
        if not any(rule.matches(host, port) for rule in self.domains):
            raise OutOfScope(f"{host}:{port} n'est pas dans le périmètre")
        path = _decode(parts.path or "/")
        full = path + ("?" + _decode(parts.query) if parts.query else "")
        for pattern in self.exclude:
            if fnmatchcase(path, pattern) or fnmatchcase(full, pattern):
                raise OutOfScope(f"chemin exclu par « {pattern} »")
        if self.exclude_risky_paths and RISKY_PATH.search(full):
            raise OutOfScope("chemin risqué (déconnexion, suppression...)")

    def allows_url(self, url: str) -> bool:
        try:
            self.check_url(url)
        except OutOfScope:
            return False
        return True

    def check_port_scan(self, host: str) -> None:
        if not self.port_scan:
            raise OutOfScope("scan de ports non autorisé (port_scan = false)")
        if not any(rule.matches_host(normalize_host(host)) for rule in self.domains):
            raise OutOfScope(f"{host} n'est pas dans le périmètre")


def _decode(text: str) -> str:
    """Décode jusqu'à stabilité pour que %6Cogout ou %256C n'évitent pas une exclusion."""
    for _ in range(5):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"Nom d'hôte invalide : {host!r}") from exc


def load_scope(path: str | Path, today: dt.date | None = None) -> Scope:
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScopeError(
            f"Fichier de périmètre introuvable : {path}. Créez-le avec « webhawk init »."
        ) from exc
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ScopeError(f"Fichier de périmètre illisible : {exc}") from exc

    auth = _table(
        data,
        "authorization",
        {"reference", "authorized_by", "valid_until", "accept_responsibility"},
    )
    scope = _table(data, "scope", {"domains", "exclude", "exclude_risky_paths", "port_scan"})
    limits = _table(data, "limits", {"requests_per_second", "max_requests", "timeout_seconds"})
    unknown = set(data) - {"authorization", "scope", "limits"}
    if unknown:
        raise ScopeError(f"Section inconnue : {', '.join(sorted(unknown))}")

    for key in ("reference", "authorized_by"):
        if not isinstance(auth.get(key), str) or not auth[key].strip():
            raise ScopeError(f"authorization.{key} doit être rempli")
    if auth.get("accept_responsibility") is not True:
        raise ScopeError(
            "Lisez DISCLAIMER.md puis mettez authorization.accept_responsibility = true"
        )
    valid_until = auth.get("valid_until")
    if isinstance(valid_until, dt.datetime):
        valid_until = valid_until.date()
    if not isinstance(valid_until, dt.date):
        raise ScopeError("authorization.valid_until doit être une date, ex. 2027-01-31")
    if valid_until < (today or dt.date.today()):
        raise ScopeError(f"L'autorisation a expiré le {valid_until}")

    domains = scope.get("domains")
    if not isinstance(domains, list) or not domains:
        raise ScopeError("scope.domains doit contenir au moins un domaine")
    exclude = scope.get("exclude", [])
    if not isinstance(exclude, list) or not all(
        isinstance(p, str) and p.startswith(("/", "*")) for p in exclude
    ):
        raise ScopeError("scope.exclude doit contenir des chemins commençant par / ou *")
    for key, default in (("exclude_risky_paths", True), ("port_scan", False)):
        if not isinstance(scope.get(key, default), bool):
            raise ScopeError(f"scope.{key} doit valoir true ou false")

    return Scope(
        reference=auth["reference"].strip(),
        authorized_by=auth["authorized_by"].strip(),
        valid_until=valid_until,
        domains=tuple(HostRule.parse(d) for d in domains),
        exclude=tuple(exclude),
        exclude_risky_paths=scope.get("exclude_risky_paths", True),
        port_scan=scope.get("port_scan", False),
        limits=Limits(
            requests_per_second=_number(limits, "requests_per_second", 5, 50),
            max_requests=int(_number(limits, "max_requests", 2000, 100_000)),
            timeout_seconds=_number(limits, "timeout_seconds", 10, 120),
        ),
    )


def _table(data: dict, name: str, allowed: set[str]) -> dict:
    table = data.get(name, {})
    if not isinstance(table, dict):
        raise ScopeError(f"[{name}] doit être une section")
    # Une faute de frappe dans « exclude » ne doit pas passer inaperçue.
    unknown = set(table) - allowed
    if unknown:
        raise ScopeError(f"Clé inconnue dans [{name}] : {', '.join(sorted(unknown))}")
    return table


def _number(table: dict, key: str, default: float, maximum: float) -> float:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 < value <= maximum:
        raise ScopeError(f"limits.{key} doit être compris entre 0 (exclu) et {maximum:g}")
    return value
