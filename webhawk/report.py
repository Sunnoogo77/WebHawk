"""Rapport JSON, réécrit après chaque module pour survivre à une interruption."""

from __future__ import annotations

import json
import os
from pathlib import Path

from webhawk import __version__
from webhawk.client import Client
from webhawk.finding import SEVERITY_ORDER
from webhawk.mapping import retest_command, techniques
from webhawk.redact import redact_url
from webhawk.runner import ScanResult

NOTICE = (
    "Ce rapport ne garantit pas que l'application est sécurisée. Il ne couvre que les tests "
    "listés dans « modules ». L'utilisateur de WebHawk est seul responsable de son usage."
)


def build_report(result: ScanResult, client: Client) -> dict:
    scope = client.scope
    findings = sorted(
        result.findings, key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.module, f.id)
    )
    return {
        "schema": 2,
        "tool": {"name": "WebHawk", "version": __version__},
        "notice": NOTICE,
        "target": redact_url(result.target),
        "authorization": {
            "reference": scope.reference,
            "authorized_by": scope.authorized_by,
            "valid_until": scope.valid_until.isoformat(),
        },
        "scan": {
            "started": result.started.isoformat(),
            "finished": result.finished.isoformat() if result.finished else None,
            "mode": "active" if result.active else "passive",
            "forms_allowed": client.allow_forms,
            # Noms seulement : les cookies et en-têtes des comptes ne sont jamais écrits.
            "accounts": [account.name for account in client.accounts],
            "tls_verified": client.verify_tls,
            "dry_run": result.dry_run,
            "incomplete": result.incomplete or result.finished is None,
            "requests": dict(client.log.counts),
        },
        "modules": [
            {"name": m.name, "status": m.status.value, "detail": m.detail, "requests": m.requests}
            for m in result.modules
        ],
        "findings": [
            finding.to_dict()
            | {
                "attack": techniques(finding.module, finding.rule),
                "retest": retest_command(redact_url(result.target), finding.module),
            }
            for finding in findings
        ],
    }


def write_report(path: Path, report: dict) -> None:
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)
        file.write("\n")
    os.replace(temporary, path)
