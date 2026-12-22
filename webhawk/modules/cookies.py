from webhawk.plugin import Confidence, Module, NotApplicable, Severity
from webhawk.redact import is_sensitive_name

OWASP = "A07:2025 Authentication Failures"


def parse_set_cookie(header: str) -> tuple[str, dict[str, str]]:
    """Nom du cookie et attributs en minuscules. La valeur n'est jamais gardée."""
    first, *attributes = header.split(";")
    name = first.split("=", 1)[0].strip()
    flags = {}
    for attribute in attributes:
        key, _, value = attribute.partition("=")
        flags[key.strip().lower()] = value.strip().lower()
    return name, flags


class Cookies(Module):
    """Attributs des cookies posés par le serveur : Secure, HttpOnly, SameSite."""

    name = "cookies"
    summary = "Attributs de sécurité des cookies"

    def run(self, ctx):
        pages = ctx.pages()
        cookies = {}
        for page in pages:
            for header in page.set_cookies:
                name, flags = parse_set_cookie(header)
                cookies.setdefault(name, (page.url, flags))
        if not cookies:
            raise NotApplicable("aucun cookie posé par les pages lues")
        for name, (url, flags) in sorted(cookies.items()):
            sensitive = is_sensitive_name(name) or name.lower() in {"connect.sid", "phpsessid"}
            problems = []
            if url.startswith("https://") and "secure" not in flags:
                problems.append("Secure absent : le cookie peut partir en HTTP clair")
            if sensitive and "httponly" not in flags:
                problems.append("HttpOnly absent : lisible par un script injecté")
            samesite = flags.get("samesite", "")
            if sensitive and samesite in ("", "none"):
                problems.append(f"SameSite={samesite or 'absent'} : envoyé par d'autres sites")
            if samesite == "none" and "secure" not in flags:
                problems.append("SameSite=None sans Secure : refusé par les navigateurs")
            if not problems:
                continue
            yield self.finding(
                "flags",
                f"Cookie {name} mal protégé",
                severity=Severity.MEDIUM if sensitive else Severity.LOW,
                confidence=Confidence.CONFIRMED,
                url=url,
                parameter=name,
                evidence=" ; ".join(problems),
                remediation="Poser les cookies de session avec Secure; HttpOnly; SameSite=Lax "
                "(ou Strict).",
                cwe="CWE-1004" if "HttpOnly" in problems[0] else "CWE-614",
                owasp=OWASP,
            )
