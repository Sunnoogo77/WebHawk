from webhawk.plugin import Confidence, Module, NotApplicable, Severity

OWASP = "A02:2025 Security Misconfiguration"


def parse_csp(header: str) -> dict[str, list[str]]:
    directives = {}
    for part in header.split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    return directives


class Csp(Module):
    """Faiblesses d'une Content-Security-Policy présente (l'absence relève de « headers »)."""

    name = "csp"
    summary = "Faiblesses de la Content-Security-Policy"

    def run(self, ctx):
        page = ctx.page()
        header = page.headers.get("Content-Security-Policy", "")
        if not header:
            raise NotApplicable("aucune CSP à analyser")
        policy = parse_csp(header)
        scripts = policy.get("script-src", policy.get("default-src"))
        problems = []
        if scripts is None:
            problems.append(("medium", "ni script-src ni default-src : scripts non limités"))
        else:
            nonce = any(s.startswith(("'nonce-", "'sha")) for s in scripts)
            if "'unsafe-inline'" in scripts and not nonce:
                problems.append(("medium", "script-src autorise 'unsafe-inline'"))
            if "'unsafe-eval'" in scripts:
                problems.append(("low", "script-src autorise 'unsafe-eval'"))
            wild = [s for s in scripts if s in ("*", "http:", "https:", "data:")]
            if wild:
                problems.append(("medium", f"script-src trop large : {' '.join(wild)}"))
        if "object-src" not in policy and "'none'" not in policy.get("default-src", []):
            problems.append(("low", "object-src absent : plugins non bloqués"))
        if "base-uri" not in policy:
            problems.append(("low", "base-uri absent : la balise <base> peut détourner les URL"))
        if not problems:
            return
        severity = (
            Severity.MEDIUM if any(level == "medium" for level, _ in problems) else Severity.LOW
        )
        yield self.finding(
            "weak-policy",
            "Content-Security-Policy trop permissive",
            severity=severity,
            confidence=Confidence.CONFIRMED,
            url=page.url,
            evidence=" ; ".join(text for _, text in problems),
            remediation="Utiliser des nonces ou des empreintes au lieu de 'unsafe-inline', "
            "ajouter object-src 'none' et base-uri 'self'.",
            cwe="CWE-693",
            owasp=OWASP,
        )
