import re

from webhawk.plugin import Confidence, Module, Severity

UP = "../" * 8
PROBES = (
    (UP + "etc/passwd", re.compile(r"root:[^:\n]*:0:0:")),
    (UP + "windows/win.ini", re.compile(r"; for 16-bit app support", re.IGNORECASE)),
)


class Lfi(Module):
    name = "lfi"
    summary = "Lecture de fichiers locaux par traversée de chemin"
    active = True

    def run(self, ctx):
        for point in ctx.points():
            reference = ctx.attempt(point.send, ctx.client)
            if reference is None:
                continue
            for probe, pattern in PROBES:
                if pattern.search(reference.text):
                    continue
                response = ctx.attempt(point.send, ctx.client, probe)
                if response is None or not pattern.search(response.text):
                    continue
                again = ctx.attempt(point.send, ctx.client, probe)
                if again is None or not pattern.search(again.text):
                    continue
                yield self.finding(
                    "path-traversal",
                    "Fichier local lisible par traversée de chemin",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    url=point.url,
                    parameter=point.parameter,
                    evidence=f"{point.method} : la structure de {probe.rsplit('../', 1)[1]} est "
                    "reconnue. Contenu non copié.",
                    remediation="Choisir le fichier dans une liste autorisée, jamais depuis un "
                    "chemin fourni par l'utilisateur.",
                    cwe="CWE-22",
                    owasp="A01:2025 Broken Access Control",
                )
                break
