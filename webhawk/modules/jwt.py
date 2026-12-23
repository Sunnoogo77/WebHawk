import base64
import json
import re

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

OWASP = "A07:2025 Authentication Failures"
TOKEN = re.compile(r"\beyJ[\w-]{5,}\.eyJ[\w-]{5,}\.[\w-]*")
SENSITIVE_CLAIM = re.compile(
    r"pass(word|wd)?|pwd|secret|private|ssn|iban|card|cvv|hash", re.IGNORECASE
)
THIRTY_DAYS = 30 * 24 * 3600


def decode(token: str) -> tuple[dict, dict] | None:
    """En-tête et contenu d'un JWT. La signature n'est ni vérifiée ni utilisée."""
    try:
        head, body = (
            json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
            for part in token.split(".")[:2]
        )
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(head, dict) or not isinstance(body, dict):
        return None
    return head, body


def _sensitive_keys(data, prefix="", depth=0):
    """Noms de champs sensibles, y compris imbriqués (data.password)."""
    if not isinstance(data, dict) or depth > 3:
        return
    for key, value in data.items():
        path = f"{prefix}{key}"
        if SENSITIVE_CLAIM.search(str(key)) and value not in (None, "", 0):
            yield path
        yield from _sensitive_keys(value, path + ".", depth + 1)


class Jwt(Module):
    """Analyse les jetons JWT vus pendant le scan, sans jamais en fabriquer ni en modifier."""

    name = "jwt"
    summary = "Jetons JWT : algorithme, expiration, données sensibles"

    def run(self, ctx):
        tokens: dict[str, str] = {}
        for account in ctx.client.accounts:
            for name, value in (*account.headers, *account.cookies):
                for match in TOKEN.finditer(value):
                    tokens.setdefault(match[0], f"compte {account.name} ({name})")
        for page in ctx.pages():
            for header in page.set_cookies:
                for match in TOKEN.finditer(header):
                    tokens.setdefault(match[0], f"cookie posé par {page.url}")
            for match in TOKEN.finditer(page.text):
                tokens.setdefault(match[0], f"corps de {page.url}")
        if not tokens:
            raise NotApplicable("aucun JWT vu (fournir un compte avec --auth)")
        url = ctx.page().url
        for index, (token, origin) in enumerate(tokens.items(), 1):
            decoded = decode(token)
            if decoded is None:
                continue
            head, body = decoded
            label = f"JWT n°{index}, {origin}"
            alg = str(head.get("alg", "")).lower()
            if alg in ("", "none"):
                yield self._finding(
                    "alg-none",
                    "JWT non signé (alg none)",
                    Severity.HIGH,
                    url,
                    label,
                    f"alg={head.get('alg', '(absent)')}",
                    "Signer tous les jetons et refuser alg none côté serveur.",
                    "CWE-347",
                )
            sensitive = sorted(set(_sensitive_keys(body)))
            if sensitive:
                yield self._finding(
                    "sensitive-claims",
                    "Données sensibles dans un JWT",
                    Severity.HIGH,
                    url,
                    label,
                    f"champs lisibles par tous : {', '.join(sensitive)} (valeurs masquées)",
                    "Un JWT n'est pas chiffré : n'y mettre que des identifiants.",
                    "CWE-312",
                )
            exp, iat = body.get("exp"), body.get("iat")
            if not isinstance(exp, int | float):
                yield self._finding(
                    "no-expiry",
                    "JWT sans date d'expiration",
                    Severity.MEDIUM,
                    url,
                    label,
                    "champ exp absent",
                    "Ajouter exp, de quelques minutes à quelques heures.",
                    "CWE-613",
                )
            elif isinstance(iat, int | float) and exp - iat > THIRTY_DAYS:
                days = int((exp - iat) // 86400)
                yield self._finding(
                    "long-expiry",
                    "JWT valable trop longtemps",
                    Severity.LOW,
                    url,
                    label,
                    f"durée de validité : {days} jours",
                    "Réduire la durée et renouveler avec un jeton de rafraîchissement.",
                    "CWE-613",
                )

    def _finding(self, rule, title, severity, url, label, detail, remediation, cwe):
        return self.finding(
            rule,
            title,
            severity=severity,
            confidence=Confidence.CONFIRMED,
            url=url,
            evidence=f"{label} : {detail}",
            remediation=remediation,
            cwe=cwe,
            owasp=OWASP,
        )
