"""Modèle commun à tous les constats."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from webhawk.redact import redact_text, redact_url


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    TENTATIVE = "tentative"  # indice à vérifier à la main
    FIRM = "firm"  # différence nette avec la réponse de référence
    CONFIRMED = "confirmed"  # preuve directe


SEVERITY_ORDER = list(Severity)


@dataclass(frozen=True)
class Finding:
    module: str
    rule: str
    title: str
    severity: Severity
    confidence: Confidence
    url: str
    evidence: str
    remediation: str
    cwe: str = ""
    owasp: str = ""
    parameter: str = ""

    @property
    def id(self) -> str:
        """Identifiant stable d'un scan à l'autre, pour suivre une correction."""
        parts = urlsplit(self.url)
        key = "|".join(
            (
                self.module,
                self.rule,
                parts.scheme,
                parts.netloc.lower(),
                parts.path or "/",
                self.parameter,
            )
        )
        return "WH-" + hashlib.sha256(key.encode()).hexdigest()[:12]

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "module": self.module,
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "url": redact_url(self.url),
            "parameter": self.parameter,
            "evidence": redact_text(self.evidence),
            "cwe": self.cwe,
            "owasp": self.owasp,
            "remediation": self.remediation,
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> Finding:
        """Relit un constat d'un rapport. Les valeurs y sont déjà masquées."""
        return cls(
            module=data["module"],
            rule=data["rule"],
            title=data["title"],
            severity=Severity(data["severity"]),
            confidence=Confidence(data["confidence"]),
            url=data["url"],
            evidence=data["evidence"],
            remediation=data["remediation"],
            cwe=data.get("cwe", ""),
            owasp=data.get("owasp", ""),
            parameter=data.get("parameter", ""),
        )
