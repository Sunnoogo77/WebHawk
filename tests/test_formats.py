import json
import stat
import subprocess

import pytest

from webhawk.cli import main
from webhawk.formats import to_html, to_sarif, write_extra
from webhawk.mapping import retest_command, techniques

EVIL = '<script>alert(1)</script>"><img src=x>'


def sample_report():
    return {
        "tool": {"version": "2.0.0a1"},
        "notice": "avis",
        "target": "http://127.0.0.1:1/",
        "authorization": {"reference": "R-1", "authorized_by": "Moi"},
        "scan": {"started": "2026-12-22T00:00:00+00:00", "mode": "active", "incomplete": False},
        "modules": [{"name": "xss", "status": "completed", "detail": EVIL, "requests": 3}],
        "findings": [
            {
                "id": "WH-abc",
                "module": "xss",
                "rule": "reflected-html",
                "title": EVIL,
                "severity": "high",
                "confidence": "firm",
                "url": "http://127.0.0.1:1/?q=" + EVIL,
                "parameter": EVIL,
                "evidence": EVIL,
                "cwe": "CWE-79",
                "owasp": "A05:2025 Injection",
                "remediation": EVIL,
                "attack": techniques("xss", "reflected-html"),
                "retest": "webhawk scan http://127.0.0.1:1/ --module xss --active",
            }
        ],
    }


def test_sarif_structure():
    sarif = to_sarif(sample_report())
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    (rule,) = run["tool"]["driver"]["rules"]
    assert rule["id"] == "xss/reflected-html"
    assert rule["properties"]["security-severity"] == "8.0"
    assert "T1189" in rule["properties"]["tags"]
    (result,) = run["results"]
    assert result["level"] == "error" and result["partialFingerprints"]["webhawkId/v1"] == "WH-abc"


def test_html_escapes_everything():
    page = to_html(sample_report())
    assert "<script>" not in page and "<img src=x>" not in page
    assert "&lt;script&gt;" in page
    assert "default-src 'none'" in page


def test_all_formats_written_privately_with_dotted_names(tmp_path):
    report_path = tmp_path / "127.0.0.1_3000_20261222.json"
    report_path.write_text("{}")
    written = write_extra(sample_report(), report_path, ("sarif", "html", "pdf"))
    assert [p.name for p in written] == [
        "127.0.0.1_3000_20261222.sarif",
        "127.0.0.1_3000_20261222.html",
        "127.0.0.1_3000_20261222.pdf",
    ]
    for path in written:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert written[2].read_bytes().startswith(b"%PDF")


def test_cli_writes_every_format(serve, tmp_path, scope_file):
    server = serve("<p>ok</p>")
    out = tmp_path / "o"
    main(
        [
            "scan",
            server.url,
            "--scope",
            scope_file(server.port),
            "--module",
            "headers",
            "--output",
            str(out),
        ]
    )
    suffixes = sorted(p.suffix for p in out.iterdir())
    assert suffixes == [".html", ".json", ".jsonl", ".pdf", ".sarif"]
    report = json.loads(next(out.glob("*.json")).read_text())
    assert report["schema"] == 2
    assert all("retest" in f and "attack" in f for f in report["findings"])


def test_cli_json_only_and_unknown_format(serve, tmp_path, scope_file):
    server = serve("<p>ok</p>")
    out = tmp_path / "o"
    base = [
        "scan",
        server.url,
        "--scope",
        scope_file(server.port),
        "--module",
        "headers",
        "--output",
        str(out),
    ]
    main([*base, "--report", "json"])
    assert sorted(p.suffix for p in out.iterdir()) == [".json", ".jsonl"]
    assert main([*base, "--report", "docx"]) == 2


@pytest.mark.parametrize(
    ("module", "rule", "expected"),
    [
        ("sqli", "error-based", "T1190"),
        ("llm", "hidden-context", "AML.T0056"),
        ("llm", "off-topic", "AML.T0051.000"),
        ("tenant", "cross-account", "T1078"),
    ],
)
def test_mapping(module, rule, expected):
    assert expected in {t["id"] for t in techniques(module, rule)}


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1:1/",
        "http://127.0.0.1:1/page.asp?item=a.html&id=2",
        "http://127.0.0.1:1/?q=$(echo PIRATE)",
        "http://127.0.0.1:1/?q=`echo PIRATE`;echo PIRATE|cat",
        "http://127.0.0.1:1/?q='; echo PIRATE; '",
    ],
)
def test_retest_command_survives_a_real_shell(target):
    command = retest_command(target, "lfi")
    # « webhawk » est remplacé par une fonction qui affiche les arguments reçus.
    script = "webhawk() { printf '%s\\n' \"$@\"; }\n" + command
    done = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=True)
    assert done.stdout.splitlines() == ["scan", target, "--module", "lfi", "--active"]
    assert done.stderr == ""


def test_retest_command_stays_plain_for_a_simple_url():
    expected = "webhawk scan http://127.0.0.1:1/ --module xss --active"
    assert retest_command("http://127.0.0.1:1/", "xss") == expected
