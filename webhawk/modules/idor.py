import re
from urllib.parse import parse_qsl, urlsplit

from webhawk.plugin import Confidence, Module, NotApplicable, Severity
from webhawk.surface import parse_links

ID_NAME = re.compile(r"(?:^|[_-])(?:id|uid|uuid|ref|num)$|[a-z]Id$", re.IGNORECASE)


class Idor(Module):
    """Repère des identifiants à examiner. Prouver un IDOR demande deux comptes (phase 4)."""

    name = "idor"
    summary = "Repérage d'identifiants dans les liens (sans les modifier)"

    def run(self, ctx):
        found = {}
        for url in parse_links(ctx.page()):
            if not ctx.client.scope.allows_url(url):
                continue
            for name, value in parse_qsl(urlsplit(url).query):
                if ID_NAME.search(name) and value.isdigit():
                    found.setdefault((urlsplit(url).path, name), url)
        if not found:
            raise NotApplicable("aucun identifiant numérique dans les liens de la page de départ")
        for (_, name), url in found.items():
            yield self.finding(
                "candidate",
                "Identifiant numérique à tester avec deux comptes",
                severity=Severity.INFO,
                confidence=Confidence.TENTATIVE,
                url=url,
                parameter=name,
                evidence=f"Le paramètre « {name} » contient un nombre prévisible.",
                remediation="Vérifier côté serveur que l'utilisateur connecté a le droit "
                "d'accéder à cet objet précis.",
                cwe="CWE-639",
                owasp="A01:2025 Broken Access Control",
            )
