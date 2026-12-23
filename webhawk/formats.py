"""Rapports SARIF, HTML et PDF, tous construits à partir du rapport JSON.

Le JSON est déjà masqué (secrets, cookies) : les autres formats n'ajoutent rien d'autre.
"""

from __future__ import annotations

import html
import json
import os
from pathlib import Path

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
# Échelle reconnue par GitHub code scanning (security-severity, de 0 à 10).
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
SEVERITY_LABEL = {
    "critical": "Critique",
    "high": "Élevée",
    "medium": "Moyenne",
    "low": "Faible",
    "info": "Info",
}
STATUS_LABEL = {
    "completed": "testé",
    "partial": "partiel",
    "not_tested": "non testé",
    "failed": "échec",
    "stopped": "arrêté",
}
COLORS = {
    "critical": "#7a1020",
    "high": "#c0392b",
    "medium": "#d68910",
    "low": "#2e86c1",
    "info": "#717d7e",
}
FORMATS = ("json", "sarif", "html", "pdf")


def _write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)


# --- SARIF --------------------------------------------------------------------


def to_sarif(report: dict) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for finding in report["findings"]:
        rule_id = f"{finding['module']}/{finding['rule']}"
        tags = ["security", finding["cwe"], finding["owasp"], *(t["id"] for t in finding["attack"])]
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id.replace("/", "-"),
                "shortDescription": {"text": finding["title"]},
                "help": {"text": finding["remediation"]},
                "properties": {
                    "tags": [t for t in tags if t],
                    "security-severity": SECURITY_SEVERITY[finding["severity"]],
                },
            },
        )
        where = f" (paramètre {finding['parameter']})" if finding["parameter"] else ""
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL[finding["severity"]],
                "message": {"text": f"{finding['title']}{where}. {finding['evidence']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": finding["url"]}}}],
                "partialFingerprints": {"webhawkId/v1": finding["id"]},
                "properties": {"confidence": finding["confidence"], "retest": finding["retest"]},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WebHawk",
                        "version": report["tool"]["version"],
                        "informationUri": "https://github.com/Sunnoogo77/WebHawk",
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [{"executionSuccessful": not report["scan"]["incomplete"]}],
                "results": results,
            }
        ],
    }


# --- HTML ---------------------------------------------------------------------

CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:980px;margin:2rem
auto;padding:0 1rem;color:#1c2833;line-height:1.5}h1{margin-bottom:.2rem}.muted{color:#5d6d7e}
.notice{background:#fef9e7;border-left:4px solid #d68910;padding:.6rem 1rem;margin:1rem 0}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}td,th{border-bottom:1px solid
#d5d8dc;padding:.35rem .5rem;text-align:left;vertical-align:top}.chips span{display:inline-block;
margin:0 .4rem .4rem 0;padding:.2rem .6rem;border-radius:1rem;color:#fff;font-weight:600}
.finding{border:1px solid #d5d8dc;border-left:6px solid;border-radius:6px;padding:.6rem 1rem;
margin:.8rem 0}.finding h3{margin:.2rem 0}code{background:#f4f6f7;padding:.1rem .3rem;
border-radius:3px;word-break:break-all}.tag{font-size:.85em;color:#5d6d7e}
"""


EMPTY = "<p>Aucun constat. Cela ne prouve pas que l'application est sécurisée.</p>"


def to_html(report: dict) -> str:
    e = html.escape
    counts: dict[str, int] = {}
    for finding in report["findings"]:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    chips = "".join(
        f'<span style="background:{COLORS[s]}">{SEVERITY_LABEL[s]} : {counts.get(s, 0)}</span>'
        for s in ("critical", "high", "medium", "low", "info")
    )
    modules = "".join(
        f"<tr><td>{e(m['name'])}</td><td>{e(STATUS_LABEL.get(m['status'], m['status']))}</td>"
        f"<td>{e(m['detail'])}</td></tr>"
        for m in report["modules"]
    )
    cards = []
    for f in report["findings"]:
        attack = ", ".join(f"{t['id']} {t['name']}" for t in f["attack"])
        where = f" — paramètre <code>{e(f['parameter'])}</code>" if f["parameter"] else ""
        cards.append(
            f'<div class="finding" style="border-left-color:{COLORS[f["severity"]]}">'
            f"<h3>{e(f['title'])}</h3>"
            f'<div class="tag">{e(SEVERITY_LABEL[f["severity"]])} · confiance '
            f"{e(f['confidence'])} · {e(f['id'])}</div>"
            f"<p><code>{e(f['url'])}</code>{where}</p>"
            f"<p><b>Preuve.</b> {e(f['evidence'])}</p>"
            f"<p><b>Correction.</b> {e(f['remediation'])}</p>"
            f'<p class="tag">{e(f["cwe"])} · {e(f["owasp"])}'
            f"{' · ' + e(attack) if attack else ''}</p>"
            f'<p class="tag">Re-tester : <code>{e(f["retest"])}</code></p></div>'
        )
    scan = report["scan"]
    state = "incomplet" if scan["incomplete"] else "terminé"
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>WebHawk : {e(report["target"])}</title><style>{CSS}</style></head><body>
<h1>Rapport WebHawk</h1>
<p class="muted">{e(report["target"])} · {e(scan["started"])} · mode {e(scan["mode"])} ·
scan {state} · WebHawk {e(report["tool"]["version"])}</p>
<div class="notice">{e(report["notice"])}</div>
<p>Autorisation : {e(report["authorization"]["reference"])}
({e(report["authorization"]["authorized_by"])})</p>
<h2>Résumé</h2><div class="chips">{chips}</div>
<h2>Constats</h2>{"".join(cards) or EMPTY}
<h2>Modules</h2><table><tr><th>Module</th><th>État</th><th>Détail</th></tr>{modules}</table>
<p class="muted">« non testé » ne veut jamais dire « sain ».</p>
</body></html>
"""


# --- PDF ----------------------------------------------------------------------


def pdf_available() -> bool:
    try:
        import reportlab  # noqa: F401
    except ImportError:
        return False
    return True


def to_pdf(report: dict, path: Path) -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    e = html.escape  # Paragraph lit un mini-HTML : tout texte doit être échappé.

    def para(text: str, style: str = "BodyText") -> Paragraph:
        return Paragraph(text, styles[style])

    scan = report["scan"]
    story = [
        para("Rapport WebHawk", "Title"),
        para(
            f"{e(report['target'])} · {e(scan['started'])} · mode {e(scan['mode'])} · "
            f"scan {'incomplet' if scan['incomplete'] else 'terminé'}"
        ),
        para(f"<i>{e(report['notice'])}</i>"),
        Spacer(1, 0.4 * cm),
    ]
    counts = [
        [SEVERITY_LABEL[s], str(sum(f["severity"] == s for f in report["findings"]))]
        for s in ("critical", "high", "medium", "low", "info")
    ]
    table = Table([["Gravité", "Constats"], *counts], colWidths=[5 * cm, 3 * cm])
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
            ]
        )
    )
    story += [para("Résumé", "Heading2"), table, para("Constats", "Heading2")]
    for f in report["findings"]:
        attack = ", ".join(f"{t['id']} {t['name']}" for t in f["attack"])
        color = COLORS[f["severity"]]
        story += [
            para(
                f'<font color="{color}"><b>[{e(SEVERITY_LABEL[f["severity"]])}]</b></font> '
                f"<b>{e(f['title'])}</b>",
                "Heading4",
            ),
            para(
                f"{e(f['url'])}" + (f" (paramètre {e(f['parameter'])})" if f["parameter"] else "")
            ),
            para(f"<b>Preuve.</b> {e(f['evidence'])}"),
            para(f"<b>Correction.</b> {e(f['remediation'])}"),
            para(f"{e(f['cwe'])} · {e(f['owasp'])}" + (f" · {e(attack)}" if attack else "")),
            para(f"<font face='Courier'>{e(f['retest'])}</font>"),
            Spacer(1, 0.3 * cm),
        ]
    if not report["findings"]:
        story.append(para("Aucun constat. Cela ne prouve pas que l'application est sécurisée."))
    rows = [["Module", "État", "Détail"]] + [
        [m["name"], STATUS_LABEL.get(m["status"], m["status"]), para(e(m["detail"]))]
        for m in report["modules"]
    ]
    modules = Table(rows, colWidths=[3 * cm, 2.5 * cm, 11 * cm], repeatRows=1)
    modules.setStyle(
        TableStyle(
            [("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]
        )
    )
    story += [para("Modules", "Heading2"), modules]
    temporary = Path(str(path) + ".tmp")
    SimpleDocTemplate(str(temporary), pagesize=A4, title="Rapport WebHawk", author="WebHawk").build(
        story
    )
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def write_extra(report: dict, json_path: Path, formats: tuple[str, ...]) -> list[Path]:
    """Écrit les formats demandés à côté du JSON. Renvoie les fichiers produits."""
    written = []
    # Pas with_suffix : « 127.0.0.1_3000 » contient des points.
    base = str(json_path)[: -len(".json")] if json_path.suffix == ".json" else str(json_path)
    if "sarif" in formats:
        path = Path(base + ".sarif")
        _write(path, json.dumps(to_sarif(report), ensure_ascii=False, indent=2).encode())
        written.append(path)
    if "html" in formats:
        path = Path(base + ".html")
        _write(path, to_html(report).encode())
        written.append(path)
    if "pdf" in formats:
        path = Path(base + ".pdf")
        to_pdf(report, path)
        written.append(path)
    return written
