import json
from urllib.parse import urljoin, urlsplit

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

OWASP = "A07:2025 Authentication Failures"
DOCUMENTS = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
)


class Oauth(Module):
    """Lit la configuration OAuth / OpenID Connect publiée et signale les flux dépréciés."""

    name = "oauth"
    summary = "Configuration OAuth 2 / OpenID Connect publiée"
    active = True

    def run(self, ctx):
        base = urljoin(ctx.page().url, "/")
        found = False
        for path in DOCUMENTS:
            url = urljoin(base, path)
            if not ctx.client.scope.allows_url(url):
                continue
            response = ctx.attempt(ctx.client.get, url)
            if response is None or response.status != 200:
                continue
            try:
                config = json.loads(response.text)
            except ValueError:
                continue
            if not isinstance(config, dict) or "issuer" not in config:
                continue
            found = True
            yield from self._check(url, config)
            break
        if not found:
            raise NotApplicable("aucune configuration OAuth/OIDC publiée sur ce domaine")

    def _check(self, url, config):
        def listed(key):
            value = config.get(key, [])
            return [str(v) for v in value] if isinstance(value, list) else []

        problems = []
        implicit = [t for t in listed("response_types_supported") if "token" in t.split()]
        if implicit:
            problems.append(("medium", f"flux implicite proposé : {', '.join(implicit)}"))
        if "password" in listed("grant_types_supported"):
            problems.append(("medium", "grant password (identifiants envoyés au client) proposé"))
        methods = listed("code_challenge_methods_supported")
        if "S256" not in methods:
            problems.append(("low", "PKCE S256 non annoncé"))
        if "plain" in methods:
            problems.append(("low", "PKCE plain accepté"))
        for key, value in config.items():
            if key.endswith("_endpoint") and isinstance(value, str):
                if urlsplit(value).scheme == "http":
                    problems.append(("medium", f"{key} en HTTP clair"))
        if not problems:
            return
        severe = any(level == "medium" for level, _ in problems)
        yield self.finding(
            "deprecated-flows",
            "Configuration OAuth/OIDC dépréciée",
            severity=Severity.MEDIUM if severe else Severity.LOW,
            confidence=Confidence.CONFIRMED,
            url=url,
            evidence=" ; ".join(text for _, text in problems),
            remediation="Suivre OAuth 2.0 Security BCP (RFC 9700) : code + PKCE S256 seulement, "
            "ni flux implicite ni grant password, HTTPS partout.",
            cwe="CWE-287",
            owasp=OWASP,
        )
