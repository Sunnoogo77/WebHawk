import re

from webhawk.plugin import Confidence, Module, Severity

URL_NAME = re.compile(
    r"^(?:url|uri|href|src|link|site|dest|destination|target|fetch|load|proxy|image|img"
    r"|feed|webhook|callback|redirect|next|return|goto|continue)(?:[_-]?(?:url|uri|to))?$",
    re.IGNORECASE,
)


class Ssrf(Module):
    """Repère les paramètres à risque sans rien injecter.

    Une preuve fiable demande un serveur témoin contrôlé par l'auditeur. Viser des
    adresses internes de la cible, comme le faisait l'ancienne version, est exclu.
    """

    name = "ssrf"
    summary = "Repérage de paramètres recevant une URL (sans injection)"

    def run(self, ctx):
        for point in ctx.points():
            if URL_NAME.match(point.parameter):
                yield self.finding(
                    "candidate",
                    "Paramètre recevant une URL : SSRF ou redirection à vérifier",
                    severity=Severity.INFO,
                    confidence=Confidence.TENTATIVE,
                    url=point.url,
                    parameter=point.parameter,
                    evidence=f"Le nom « {point.parameter} » évoque une URL.",
                    remediation="N'accepter que des destinations d'une liste autorisée et "
                    "bloquer les adresses internes côté serveur.",
                    cwe="CWE-918",
                    owasp="A01:2025 Broken Access Control",
                )
