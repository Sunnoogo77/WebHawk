import re

from webhawk.plugin import Confidence, Module, Severity

ERRORS = re.compile(
    r"You have an error in your SQL syntax|check the manual that corresponds to your \w+ server"
    r"|Unclosed quotation mark after|Incorrect syntax near|ORA-\d{5}|quoted string not properly"
    r"|PG::SyntaxError|unterminated quoted string at or near|PSQLException"
    r"|SQLITE_ERROR|sqlite3\.OperationalError|near \"[^\"]*\": syntax error"
    r"|SQLSTATE\[\w+\]|unrecognized token: \""
    # HSQLDB (Java) : chaîne non terminée.
    r"|malformed (?:binary |bit )?string: |org\.hsqldb\.HsqlException",
    re.IGNORECASE,
)
# Uniquement des guillemets. « OR 1=1 » est exclu : dans un UPDATE ou un DELETE,
# il s'appliquerait à toutes les lignes. Un guillemet doublé est la forme échappée
# correcte en SQL : il sert de contre-épreuve.
PROBES = (("'", "''"), ('"', '""'))


def _error(ctx, point, value):
    response = ctx.attempt(point.send, ctx.client, value)
    if response is None:
        return None
    return ERRORS.search(response.text)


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
            for broken, balanced in PROBES:
                match = _error(ctx, point, original + broken)
                if not match:
                    continue
                # 1. L'erreur se reproduit. 2. La forme échappée ne la provoque pas.
                if not _error(ctx, point, original + broken):
                    continue
                if _error(ctx, point, original + balanced):
                    continue
                yield self.finding(
                    "error-based",
                    "Erreur SQL déclenchée par un guillemet",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    url=point.url,
                    parameter=point.parameter,
                    evidence=f"{point.method} : {broken} ajouté provoque « {match[0][:80]} » "
                    f"deux fois ; {balanced} (forme échappée) ne la provoque pas.",
                    remediation="Utiliser des requêtes paramétrées et masquer les erreurs SQL.",
                    cwe="CWE-89",
                    owasp="A05:2025 Injection",
                )
                break
