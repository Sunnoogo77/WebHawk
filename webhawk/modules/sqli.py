import re

from webhawk.plugin import Confidence, Module, Severity

ERRORS = re.compile(
    r"You have an error in your SQL syntax|check the manual that corresponds to your \w+ server"
    r"|Unclosed quotation mark after|Incorrect syntax near|ORA-\d{5}|quoted string not properly"
    r"|PG::SyntaxError|unterminated quoted string at or near|PSQLException"
    r"|SQLITE_ERROR|sqlite3\.OperationalError|near \"[^\"]*\": syntax error"
    r"|SQLSTATE\[\w+\]|unrecognized token: \"",
    re.IGNORECASE,
)
# Uniquement des guillemets isolés. « OR 1=1 » est exclu : dans un UPDATE ou un
# DELETE, il s'appliquerait à toutes les lignes.
PROBES = ("'", '"')


class Sqli(Module):
    name = "sqli"
    summary = "Erreurs SQL provoquées par un guillemet"
    active = True

    def run(self, ctx):
        for point in ctx.points():
            reference = ctx.attempt(point.send, ctx.client)
            if reference is None or ERRORS.search(reference.text):
                continue
            original = dict(point.params)[point.parameter]
            for probe in PROBES:
                response = ctx.attempt(point.send, ctx.client, original + probe)
                match = response and ERRORS.search(response.text)
                if not match:
                    continue
                yield self.finding(
                    "error-based",
                    "Erreur SQL déclenchée par un guillemet",
                    severity=Severity.HIGH,
                    confidence=Confidence.FIRM,
                    url=point.url,
                    parameter=point.parameter,
                    evidence=f"{point.method} avec {probe} ajouté : « {match[0][:80]} ». "
                    "Absent de la réponse normale.",
                    remediation="Utiliser des requêtes paramétrées et masquer les erreurs SQL.",
                    cwe="CWE-89",
                    owasp="A05:2025 Injection",
                )
                break
