import re
import secrets

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

COMMAND_NAME = re.compile(
    r"^(?:cmd|exec|execute|command|shell|ping|host|ip|process|run|task|system)$", re.IGNORECASE
)


def probes(a: int, b: int) -> tuple[str, ...]:
    """Un calcul affiché, rien d'autre : ni lecture, ni écriture, ni réseau, ni attente."""
    unix = f"echo wh$(({a}*{b}))"
    return (f";{unix}", f"|{unix}", f"&set /a {a}*{b}")


class Rce(Module):
    name = "rce"
    summary = "Exécution de commande, prouvée par un calcul inoffensif"
    active = True

    def run(self, ctx):
        points = [p for p in ctx.points() if COMMAND_NAME.match(p.parameter)]
        if not points:
            raise NotApplicable("aucun paramètre évoquant une commande sur la page de départ")
        for point in points:
            a, b = 10_000 + secrets.randbelow(80_000), 10_000 + secrets.randbelow(80_000)
            # Le résultat n'est jamais dans la requête : un simple réaffichage ne trompe pas.
            result = str(a * b)
            original = dict(point.params)[point.parameter]
            for probe in probes(a, b):
                response = ctx.attempt(point.send, ctx.client, original + probe)
                if response is None or result not in response.text:
                    continue
                yield self.finding(
                    "command-injection",
                    "Commande exécutée par le serveur",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    url=point.url,
                    parameter=point.parameter,
                    evidence=f"{point.method} : le serveur a calculé {a} × {b} = {result}.",
                    remediation="Ne jamais passer une entrée utilisateur à un shell ; appeler le "
                    "programme avec une liste d'arguments validés.",
                    cwe="CWE-78",
                    owasp="A05:2025 Injection",
                )
                break
