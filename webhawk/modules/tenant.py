from urllib.parse import urljoin

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

OWASP = "A01:2025 Broken Access Control"
MAX_RESOURCES = 20


class Tenant(Module):
    """Vérifie qu'un compte ne lit pas les données d'un autre, ni un visiteur anonyme.

    Uniquement des lectures (GET). Les pages testées sont celles listées dans `own` pour
    chaque compte, plus les pages explorées où apparaît le `marker` du premier compte.
    La preuve la plus forte est le marker du propriétaire dans la réponse de l'autre.
    """

    name = "tenant"
    summary = "Isolation entre comptes et accès sans connexion"
    active = True

    def run(self, ctx):
        accounts = ctx.client.accounts
        if not accounts:
            raise NotApplicable("aucun compte fourni (--auth)")
        base = urljoin(ctx.page().url, "/")
        resources = {a.name: [urljoin(base, path) for path in a.own] for a in accounts}
        owner = accounts[0]
        if owner.marker:
            for page in ctx.pages():
                if owner.marker in page.text and page.url not in resources[owner.name]:
                    resources[owner.name].append(page.url)
        if not any(resources.values()):
            raise NotApplicable("aucune page propre à un compte (renseigner own ou marker)")
        for account in accounts:
            others = [a for a in accounts if a is not account] + [None]
            for url in resources[account.name][:MAX_RESOURCES]:
                reference = ctx.attempt(ctx.client.get, url, account=account)
                if reference is None or reference.status != 200:
                    continue
                if account.marker and account.marker not in reference.text:
                    continue
                for other in others:
                    if self._leaks(ctx, url, account, other, reference.text) and self._leaks(
                        ctx, url, account, other, reference.text
                    ):  # deux fois : écarte un cache ou une page instable
                        yield self._finding(url, account, other)

    @staticmethod
    def _leaks(ctx, url, account, other, reference_text):
        response = ctx.attempt(ctx.client.get, url, account=other)
        if response is None or response.status != 200 or response.blocked_redirect:
            return False
        if account.marker:
            return account.marker in response.text
        return len(reference_text) > 50 and response.text.strip() == reference_text.strip()

    def _finding(self, url, account, other):
        who = f"le compte {other.name}" if other else "un visiteur non connecté"
        proof = (
            f"le marqueur de {account.name} apparaît dans la réponse"
            if account.marker
            else "réponse identique à celle du propriétaire"
        )
        return self.finding(
            "cross-account" if other else "unauthenticated",
            f"Données de {account.name} lisibles par {who}",
            severity=Severity.HIGH if other else Severity.CRITICAL,
            confidence=Confidence.CONFIRMED if account.marker else Confidence.FIRM,
            url=url,
            evidence=f"GET par {who} : {proof} (vérifié deux fois)",
            remediation="Vérifier côté serveur, à chaque requête, que la ressource appartient "
            "à l'utilisateur connecté (ou à son organisation).",
            cwe="CWE-639",
            owasp=OWASP,
        )
