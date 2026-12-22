import secrets

from webhawk.plugin import Confidence, Module, Severity


class Xss(Module):
    """Injecte une balise inconnue et inerte : aucun script, aucun événement, aucun lien."""

    name = "xss"
    summary = "Balises HTML renvoyées sans échappement"
    active = True

    def run(self, ctx):
        for point in ctx.points():
            tag = "wh" + secrets.token_hex(5)
            response = ctx.attempt(point.send, ctx.client, f"<{tag}>")
            if response is None or not response.is_html or f"<{tag}>" not in response.text:
                continue
            yield self.finding(
                "reflected-html",
                "Balise HTML renvoyée sans échappement (XSS probable)",
                severity=Severity.HIGH,
                confidence=Confidence.FIRM,
                url=point.url,
                parameter=point.parameter,
                evidence=f"{point.method} : la balise inerte <{tag}> revient intacte dans le HTML.",
                remediation="Échapper la valeur selon son contexte d'affichage et ajouter une CSP.",
                cwe="CWE-79",
                owasp="A05:2025 Injection",
            )
