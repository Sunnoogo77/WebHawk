"""Comptes de test pour les scans connectés.

Le fichier d'authentification est séparé du périmètre : il contient des secrets et
ne doit jamais être versionné. Ses valeurs n'apparaissent ni dans les rapports ni
dans le journal ; seuls les noms des comptes y figurent.

Exemple (auth.toml) :

    [[account]]
    name = "alice"
    headers = { Authorization = "Bearer ..." }
    cookies = { session = "..." }
    # Texte qui n'apparaît que dans les données d'alice (son e-mail par exemple).
    marker = "alice@test.local"
    # Pages qui appartiennent à alice. Un autre compte ne doit pas les voir.
    own = ["/api/orders/12", "/profile"]

Avec deux comptes, le module « tenant » vérifie que l'un ne voit pas les données de l'autre.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from webhawk.scope import ScopeError

_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_HEADER = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}


@dataclass(frozen=True)
class Account:
    name: str
    headers: tuple[tuple[str, str], ...] = ()
    cookies: tuple[tuple[str, str], ...] = ()
    marker: str = ""
    own: tuple[str, ...] = field(default_factory=tuple)

    def request_headers(self) -> dict[str, str]:
        headers = dict(self.headers)
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies)
        return headers


def load_accounts(path: str | Path) -> list[Account]:
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScopeError(f"Fichier d'authentification introuvable : {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ScopeError(f"Fichier d'authentification invalide : {exc}") from exc
    raw = data.get("account")
    if not isinstance(raw, list) or not raw:
        raise ScopeError("Le fichier d'authentification doit contenir au moins un [[account]]")
    accounts, names = [], set()
    for entry in raw:
        if not isinstance(entry, dict):
            raise ScopeError("Chaque [[account]] doit être une table")
        unknown = set(entry) - {"name", "headers", "cookies", "marker", "own"}
        if unknown:
            raise ScopeError(f"Clés inconnues dans [[account]] : {', '.join(sorted(unknown))}")
        name = entry.get("name", "")
        if not isinstance(name, str) or not _NAME.match(name) or name in names:
            raise ScopeError("Chaque compte a besoin d'un nom unique (lettres, chiffres, - et _)")
        names.add(name)
        headers = _pairs(entry.get("headers", {}), f"{name}.headers")
        for header, _ in headers:
            if not _HEADER.match(header) or header.lower() in _FORBIDDEN_HEADERS:
                raise ScopeError(f"En-tête refusé pour {name} : {header}")
        cookies = _pairs(entry.get("cookies", {}), f"{name}.cookies")
        if not headers and not cookies:
            raise ScopeError(f"Le compte {name} n'a ni en-tête ni cookie")
        marker = entry.get("marker", "")
        own = entry.get("own", [])
        if not isinstance(marker, str) or not isinstance(own, list):
            raise ScopeError(f"marker doit être un texte et own une liste ({name})")
        if marker and len(marker) < 6:
            raise ScopeError(f"marker trop court pour {name} : 6 caractères minimum")
        if not all(isinstance(item, str) and item.startswith("/") for item in own):
            raise ScopeError(f"own doit lister des chemins commençant par / ({name})")
        accounts.append(Account(name, headers, cookies, marker, tuple(own)))
    return accounts


def _pairs(table: object, where: str) -> tuple[tuple[str, str], ...]:
    if not isinstance(table, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and "\n" not in v and "\r" not in v
        for k, v in table.items()
    ):
        raise ScopeError(f"{where} doit associer des noms à des textes d'une ligne")
    return tuple(table.items())
