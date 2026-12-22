"""Bibliothèques connues pour des failles publiées, repérées à leur numéro de version.

La table est volontairement courte et vérifiable : chaque ligne cite un identifiant CVE
ou une fin de support officielle. Elle ne remplace pas un outil d'inventaire complet
(npm audit, OSV-Scanner) lancé sur le code source.
"""

import re

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

OWASP = "A03:2025 Software Supply Chain Failures"

# (nom, motif qui capture la version, version corrigée, gravité, référence)
LIBRARIES = (
    (
        "jQuery",
        r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
        "3.5.0",
        Severity.MEDIUM,
        "CVE-2020-11022, CVE-2020-11023 (XSS)",
    ),
    (
        "AngularJS",
        r"AngularJS v(1\.\d+\.\d+)",
        "999",
        Severity.MEDIUM,
        "AngularJS 1.x n'est plus maintenu depuis fin 2021",
    ),
    (
        "Bootstrap",
        r"Bootstrap v(\d+\.\d+\.\d+)",
        "3.4.1",
        Severity.LOW,
        "CVE-2019-8331 (XSS dans tooltip/popover)",
    ),
    (
        "Lodash",
        r"(?:lodash|Lodash) <https://lodash\.com/>.*?VERSION\s*=\s*['\"](\d+\.\d+\.\d+)",
        "4.17.21",
        Severity.MEDIUM,
        "CVE-2021-23337 (injection via template)",
    ),
    (
        "Lodash",
        r"\bvar VERSION = ['\"](4\.\d+\.\d+)['\"];[\s\S]{0,400}lodash",
        "4.17.21",
        Severity.MEDIUM,
        "CVE-2021-23337 (injection via template)",
    ),
    (
        "Moment.js",
        r"//! moment\.js\s*\n//! version : (\d+\.\d+\.\d+)",
        "2.29.4",
        Severity.LOW,
        "CVE-2022-31129 (déni de service par expression régulière)",
    ),
    (
        "Handlebars",
        r"Handlebars v(\d+\.\d+\.\d+)",
        "4.7.7",
        Severity.MEDIUM,
        "CVE-2021-23369 (exécution de code via les modèles)",
    ),
)
# Bootstrap 4.x : la correction de CVE-2019-8331 est 4.3.1.
BRANCH_FIX = {("Bootstrap", 4): "4.3.1"}
SERVERS = (
    (
        "Apache",
        re.compile(r"Apache/(2\.4\.49|2\.4\.50)\b"),
        Severity.CRITICAL,
        "CVE-2021-41773 et CVE-2021-42013 (traversée de chemin, exécution de code)",
    ),
    (
        "PHP",
        re.compile(r"PHP/([5-7]\.\d+\.\d+|8\.[01]\.\d+)\b"),
        Severity.MEDIUM,
        "version de PHP qui ne reçoit plus de correctifs de sécurité",
    ),
)


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


class Components(Module):
    name = "components"
    summary = "Bibliothèques et serveurs aux failles connues"

    def run(self, ctx):
        sources = [(p.url, p.text) for p in ctx.pages()]
        sources += [(s.url, s.text) for s in ctx.scripts()]
        reported = set()
        for url, text in sources:
            for name, pattern, fixed, severity, reference in LIBRARIES:
                match = re.search(pattern, text[:200_000])
                if not match:
                    continue
                version = match[1]
                fixed = BRANCH_FIX.get((name, version_tuple(version)[0]), fixed)
                if version_tuple(version) >= version_tuple(fixed) or (name, version) in reported:
                    continue
                reported.add((name, version))
                yield self._finding(
                    name,
                    version,
                    url,
                    severity,
                    reference,
                    f"Mettre {name} à jour (au moins {fixed})."
                    if fixed != "999"
                    else f"Migrer hors de {name}.",
                )
        page = ctx.page()
        banner = " ".join(page.headers.get(h, "") for h in ("Server", "X-Powered-By"))
        for name, pattern, severity, reference in SERVERS:
            match = pattern.search(banner)
            if match and (name, match[1]) not in reported:
                reported.add((name, match[1]))
                yield self._finding(
                    name,
                    match[1],
                    page.url,
                    severity,
                    reference,
                    f"Mettre {name} à jour et masquer sa version.",
                )
        if not sources:
            raise NotApplicable("aucun contenu à analyser")

    def _finding(self, name, version, url, severity, reference, remediation):
        return self.finding(
            f"outdated-{name.lower().replace('.', '')}",
            f"{name} {version} a des failles connues",
            severity=severity,
            confidence=Confidence.FIRM,
            url=url,
            evidence=f"{name} {version} : {reference}",
            remediation=remediation,
            cwe="CWE-1395",
            owasp=OWASP,
        )
