import re

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

SIX_MONTHS = 15_552_000


class Headers(Module):
    name = "headers"
    summary = "En-têtes de sécurité HTTP"

    def run(self, ctx):
        page = ctx.page()
        if page.simulated:
            raise NotApplicable("simulation : aucune réponse à analyser")
        headers = page.headers

        def missing(rule, title, severity, evidence, remediation, cwe="CWE-693"):
            return self.finding(
                rule,
                title,
                severity=severity,
                confidence=Confidence.CONFIRMED,
                url=page.url,
                evidence=evidence,
                remediation=remediation,
                cwe=cwe,
                owasp="A02:2025 Security Misconfiguration",
            )

        if page.url.startswith("https://"):
            hsts = headers.get("Strict-Transport-Security", "")
            age = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
            if not age or int(age[1]) < SIX_MONTHS:
                yield missing(
                    "hsts",
                    "HSTS absent ou trop court",
                    Severity.LOW,
                    f"Strict-Transport-Security: {hsts or '(absent)'}",
                    "Envoyer Strict-Transport-Security avec max-age d'au moins 6 mois.",
                    "CWE-319",
                )
        csp = headers.get("Content-Security-Policy", "")
        if page.is_html and not csp:
            yield missing(
                "csp",
                "Content-Security-Policy absente",
                Severity.LOW,
                "Content-Security-Policy: (absent)",
                "Définir une CSP, d'abord en mode Report-Only pour repérer les blocages.",
            )
        framing = headers.get("X-Frame-Options", "").strip().upper()
        if (
            page.is_html
            and framing not in ("DENY", "SAMEORIGIN")
            and ("frame-ancestors" not in csp.lower())
        ):
            yield missing(
                "framing",
                "Page affichable dans un cadre (clickjacking)",
                Severity.LOW,
                f"X-Frame-Options: {framing or '(absent)'} ; frame-ancestors absent de la CSP",
                "Ajouter la directive CSP frame-ancestors 'none' ou 'self'.",
                "CWE-1021",
            )
        nosniff = headers.get("X-Content-Type-Options", "")
        if nosniff.strip().lower() != "nosniff":
            yield missing(
                "nosniff",
                "X-Content-Type-Options absent",
                Severity.LOW,
                f"X-Content-Type-Options: {nosniff or '(absent)'}",
                "Envoyer X-Content-Type-Options: nosniff.",
            )
        if page.is_html and not headers.get("Referrer-Policy"):
            yield missing(
                "referrer",
                "Referrer-Policy absente",
                Severity.INFO,
                "Referrer-Policy: (absent)",
                "Envoyer par exemple Referrer-Policy: strict-origin-when-cross-origin.",
            )
