import re

from webhawk.plugin import Confidence, Module, NotApplicable, Severity
from webhawk.surface import parse_forms

TOKEN_NAME = re.compile(r"csrf|xsrf|authenticity|token|nonce", re.IGNORECASE)


class Csrf(Module):
    name = "csrf"
    summary = "Formulaires POST sans jeton anti-CSRF visible"

    def run(self, ctx):
        page = ctx.page()
        forms = [form for form in parse_forms(page) if form.method == "POST"]
        if not forms:
            raise NotApplicable("aucun formulaire POST sur la page de départ")
        for form in forms:
            if any(TOKEN_NAME.search(name) for name, _ in form.fields):
                continue
            yield self.finding(
                "missing-token",
                "Formulaire POST sans jeton anti-CSRF visible",
                severity=Severity.LOW,
                confidence=Confidence.TENTATIVE,
                url=form.action,
                evidence="Champs : " + (", ".join(name for name, _ in form.fields) or "aucun"),
                remediation="Vérifier que le formulaire modifie des données et qu'aucune autre "
                "protection n'existe (cookie SameSite, contrôle d'Origin). Sinon, ajouter un "
                "jeton anti-CSRF.",
                cwe="CWE-352",
                owasp="A01:2025 Broken Access Control",
            )
