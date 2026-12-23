import math
import re
from collections import Counter
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

OWASP = "A04:2025 Cryptographic Failures"
# (type, motif, gravité). Les clés Google sont souvent publiques par conception.
PATTERNS = (
    ("clé privée", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), Severity.CRITICAL),
    ("clé d'accès AWS", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), Severity.HIGH),
    ("clé secrète Stripe", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}"), Severity.CRITICAL),
    (
        "jeton GitHub",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_\w{40,}"),
        Severity.HIGH,
    ),
    ("jeton Slack", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), Severity.HIGH),
    ("clé OpenAI", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"), Severity.HIGH),
    ("clé Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}"), Severity.HIGH),
    ("clé Google API", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), Severity.LOW),
)
GENERIC = re.compile(
    r"""(?i)["']?(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password)"""
    r"""["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=]{20,})["']"""
)
MAP_REF = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]+\.map)\b")


def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def mask(value: str) -> str:
    """Jamais le secret entier : 4 premiers caractères et longueur."""
    return f"{value[:4]}… ({len(value)} caractères)"


class Secrets(Module):
    """Secrets dans le HTML et le JavaScript servis. Détectés, jamais essayés ni utilisés."""

    name = "secrets"
    summary = "Clés et jetons visibles dans le code servi, source maps"

    def run(self, ctx):
        sources = []
        for page in ctx.pages():
            if page.is_html:
                soup = BeautifulSoup(page.text, "html.parser")
                inline = "\n".join(t.get_text() for t in soup.find_all("script", src=False))
                sources.append((page.url, inline))
            else:
                sources.append((page.url, page.text))
        sources += [(script.url, script.text) for script in ctx.scripts()]
        if not sources:
            raise NotApplicable("aucun code à analyser")
        seen = set()
        for url, text in sources:
            for kind, pattern, severity in PATTERNS:
                for match in pattern.finditer(text):
                    if (kind, match[0]) in seen:
                        continue
                    seen.add((kind, match[0]))
                    yield self._secret(url, kind, match[0], severity)
            for match in GENERIC.finditer(text):
                value = match[1]
                if value in {s for _, s in seen} or entropy(value) < 3.5:
                    continue
                seen.add(("générique", value))
                yield self._secret(
                    url, "secret probable", value, Severity.MEDIUM, Confidence.TENTATIVE
                )
        if ctx.explore:
            yield from self._source_maps(ctx)

    def _secret(self, url, kind, value, severity, confidence=Confidence.FIRM):
        return self.finding(
            f"exposed-{kind.split()[0].lower()}",
            f"{kind[0].upper()}{kind[1:]} visible dans le code servi",
            severity=severity,
            confidence=confidence,
            url=url,
            evidence=f"{kind} : {mask(value)}. Valeur non testée.",
            remediation="Révoquer ce secret immédiatement, puis le garder côté serveur "
            "(variable d'environnement, coffre à secrets).",
            cwe="CWE-798",
            owasp=OWASP,
        )

    def _source_maps(self, ctx):
        for script in ctx.scripts()[:20]:
            match = MAP_REF.search(script.text[-2000:])
            if not match or match[1].startswith("data:"):
                continue
            url = urljoin(script.url, match[1])
            if not ctx.client.scope.allows_url(url):
                continue
            response = ctx.attempt(ctx.client.get, url)
            if response is None or response.status != 200 or '"mappings"' not in response.text:
                continue
            yield self.finding(
                "source-map",
                "Source map publique (code source lisible)",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                url=url,
                evidence=f"servie pour {script.url}",
                remediation="Ne pas déployer les fichiers .map en production, ou les réserver "
                "à l'équipe.",
                cwe="CWE-540",
                owasp="A02:2025 Security Misconfiguration",
            )
            for kind, pattern, severity in PATTERNS:
                found = pattern.search(response.text)
                if found:
                    yield self._secret(url, kind, found[0], severity)
