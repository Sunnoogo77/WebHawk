import re

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

OWASP = "A02:2025 Security Misconfiguration"
STORAGE = (
    (
        "Amazon S3",
        re.compile(
            r"\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com"
            r"|\bs3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])"
        ),
    ),
    (
        "Google Cloud Storage",
        re.compile(
            r"\bstorage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])"
            r"|\b([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com"
        ),
    ),
    ("Azure Blob", re.compile(r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net")),
    ("Firebase", re.compile(r"\b([a-z0-9-]{3,63})\.firebaseio\.com")),
)
LISTING = re.compile(r"<ListBucketResult|<EnumerationResults|\"kind\":\s*\"storage#objects\"")


class Cloud(Module):
    """Stockages cloud cités par l'application.

    Un stockage hors périmètre n'est jamais contacté : il est seulement listé pour une
    vérification manuelle. S'il est dans le périmètre, une lecture de sa racine montre
    si son contenu est listable publiquement.
    """

    name = "cloud"
    summary = "Stockages cloud cités (S3, GCS, Azure, Firebase)"

    def run(self, ctx):
        sources = [(p.url, p.text) for p in ctx.pages()]
        sources += [(s.url, s.text) for s in ctx.scripts()]
        found: dict[tuple[str, str], tuple[str, str]] = {}
        for url, text in sources:
            for kind, pattern in STORAGE:
                for match in pattern.finditer(text):
                    host = match[0].split("/")[0]
                    name = next(g for g in match.groups() if g)
                    found.setdefault((kind, name), (url, f"https://{host}/"))
        if not found:
            raise NotApplicable("aucun stockage cloud cité")
        for (kind, name), (url, root) in sorted(found.items()):
            if ctx.explore and ctx.client.scope.allows_url(root):
                response = ctx.attempt(ctx.client.get, root)
                if (
                    response is not None
                    and response.status == 200
                    and LISTING.search(response.text)
                ):
                    yield self.finding(
                        "public-listing",
                        f"Stockage {kind} listable publiquement",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        url=root,
                        evidence="la racine renvoie la liste des fichiers (non téléchargés)",
                        remediation="Bloquer l'accès public au stockage et servir les fichiers "
                        "par des URL signées.",
                        cwe="CWE-732",
                        owasp=OWASP,
                    )
                    continue
            yield self.finding(
                "referenced",
                f"Stockage {kind} cité : {name}",
                severity=Severity.INFO,
                confidence=Confidence.TENTATIVE,
                url=url,
                parameter=name,
                evidence=f"{root} : hors périmètre ou non testé ; vérifier ses droits à la main",
                remediation="Vérifier que ce stockage n'autorise ni la liste ni l'écriture "
                "publiques.",
                cwe="CWE-732",
                owasp=OWASP,
            )
