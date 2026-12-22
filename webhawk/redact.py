"""Masquage des secrets. Tout ce qui est affiché ou écrit passe par ici."""

from __future__ import annotations

import re
from urllib.parse import quote, unquote_plus, urlsplit, urlunsplit

MASK = "***"

_SENSITIVE_NAME = re.compile(
    r"pass(word|wd)?|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth"
    r"|session|sess(id)?$|sid$|jwt|csrf|xsrf|signature|^sig$|credential|^code$",
    re.IGNORECASE,
)
_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
}
_PATTERNS = [
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
    ),
    re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*"),  # JWT
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_\w{20,}|\bgithub_pat_\w{20,}"),
    re.compile(r"\bsk[-_](?:[\w-]+[-_])?\w{16,}"),
    re.compile(r"\bxox[abprs]-[\w-]{10,}"),
    re.compile(r"\bAIza[\w-]{30,}"),
]
_BEARER = re.compile(r"\b(Bearer|Basic)\s+[\w.~+/=-]{6,}", re.IGNORECASE)
_KEY_VALUE = re.compile(
    r"""(?P<key>[\w.-]{2,40})(?P<sep>["']?\s*[=:]\s*["']?)(?P<value>[^\s"'&;,<>]+)"""
)
_COOKIE_VALUE = re.compile(r"^(\s*[^=;\s]+)=[^;]*")


def is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME.search(name))


def redact_text(text: str) -> str:
    for pattern in _PATTERNS:
        text = pattern.sub(MASK, text)
    text = _BEARER.sub(rf"\1 {MASK}", text)

    output, position = [], 0
    while match := _KEY_VALUE.search(text, position):
        output.append(text[position : match.start("value")])
        if is_sensitive_name(match["key"]):
            output.append(MASK)
            position = match.end()
        else:
            # Reprendre à la valeur : « Erreur: password=x » contient une seconde paire.
            position = match.start("value")
    return "".join(output) + text[position:]


def redact_header(name: str, value: str) -> str:
    lowered = name.lower()
    if lowered == "set-cookie":
        return _COOKIE_VALUE.sub(rf"\1={MASK}", value)
    if lowered in _SENSITIVE_HEADERS:
        return MASK
    return redact_text(value)


def redact_url(url: str) -> str:
    """Masque identifiants et paramètres sensibles, garde le reste de l'URL lisible."""
    parts = urlsplit(url)
    netloc = parts.netloc.rpartition("@")[2]
    query = []
    for pair in parts.query.split("&") if parts.query else []:
        name, sep, value = pair.partition("=")
        if sep and is_sensitive_name(unquote_plus(name)):
            value = quote(MASK, safe="*")
        query.append(f"{name}{sep}{value}")
    fragment = redact_text(parts.fragment)
    return redact_text(urlunsplit((parts.scheme, netloc, parts.path, "&".join(query), fragment)))
