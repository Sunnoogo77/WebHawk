import secrets

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

OWASP = "A01:2025 Broken Access Control"


class Cors(Module):
    """Demande la page avec une origine inventée et regarde si le serveur l'accepte.

    Une simple lecture, avec un en-tête Origin de plus : rien n'est modifié.
    """

    name = "cors"
    summary = "Origines acceptées par le partage entre sites (CORS)"
    active = True

    def run(self, ctx):
        targets = [ctx.page().url]
        targets += [p.url for p in ctx.pages() if "json" in p.content_type][:5]
        tested = 0
        for url in dict.fromkeys(targets):
            origin = f"https://wh-{secrets.token_hex(4)}.invalid"
            for sent in (origin, "null"):
                response = ctx.attempt(ctx.client.get, url, headers={"Origin": sent})
                if response is None:
                    continue
                tested += 1
                allowed = response.headers.get("Access-Control-Allow-Origin", "").strip()
                credentials = (
                    response.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
                )
                if allowed != sent:
                    continue
                label = "toute origine" if sent == origin else "l'origine null"
                yield self.finding(
                    "reflected-origin" if sent == origin else "null-origin",
                    f"CORS accepte {label}" + (" avec cookies" if credentials else ""),
                    severity=Severity.HIGH if credentials else Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    url=url,
                    evidence=f"Origin: {sent} → Access-Control-Allow-Origin: {allowed}, "
                    f"Access-Control-Allow-Credentials: {'true' if credentials else 'absent'}",
                    remediation="N'autoriser qu'une liste fixe d'origines connues ; ne jamais "
                    "renvoyer l'origine reçue telle quelle ni accepter null.",
                    cwe="CWE-942",
                    owasp=OWASP,
                )
                break
        if not tested:
            raise NotApplicable("aucune réponse exploitable")
