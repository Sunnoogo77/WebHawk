import secrets

from webhawk.plugin import Confidence, Module, Severity


def _reflected(ctx, point, tag):
    response = ctx.attempt(point.send, ctx.client, f"<{tag}>")
    return response is not None and response.is_html and f"<{tag}>" in response.text


class Xss(Module):
    """Injecte une balise inconnue et inerte : aucun script, aucun événement, aucun lien."""

    name = "xss"
    summary = "Balises HTML renvoyées sans échappement"
    active = True

    def run(self, ctx):
        for point in ctx.points():
            first = "wh" + secrets.token_hex(5)
            if not _reflected(ctx, point, first):
                continue
            # Confirmation avec une seconde balise différente : écarte un hasard ou un cache.
            second = "wh" + secrets.token_hex(5)
            if not _reflected(ctx, point, second):
                continue
            yield self.finding(
                "reflected-html",
                "Balise HTML renvoyée sans échappement (XSS probable)",
                severity=Severity.HIGH,
                confidence=Confidence.FIRM,
                url=point.url,
                parameter=point.parameter,
                evidence=f"{point.method} : deux balises inertes (<{first}>, <{second}>) "
                "reviennent intactes dans le HTML.",
                remediation="Échapper la valeur selon son contexte d'affichage et ajouter une CSP.",
                cwe="CWE-79",
                owasp="A05:2025 Injection",
            )
