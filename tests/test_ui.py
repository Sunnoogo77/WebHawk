from rich.console import Console

from webhawk.modules import MODULES
from webhawk.ui import ScanView


def view(quiet=False):
    console = Console(record=True, width=120, force_terminal=False)
    return ScanView(quiet, console=console, spinner=False), console


def test_summary_lists_findings_and_untested_modules():
    v, console = view()
    finding = {
        "severity": "high",
        "title": "Données de bob lisibles",
        "url": "http://127.0.0.1:3000/rest/basket/7",
        "parameter": "",
        "confidence": "tentative",
    }
    modules = [{"name": "tenant", "status": "completed"}, {"name": "sqli", "status": "not_tested"}]
    v.summary([finding], modules, 12, ["r.json"])
    out = console.export_text()
    assert "ÉLEVÉE" in out and "Données de bob lisibles" in out and "à vérifier" in out
    assert "1/2 modules testés" in out and "sqli" in out and "r.json" in out


def test_quiet_hides_banner_and_progress():
    v, console = view(quiet=True)
    v.banner([("cible", "http://x")], 1)
    v.module_done("headers", "completed", "", 0, 1)
    assert console.export_text().strip() == ""


def test_module_list_shows_every_module():
    v, console = view()
    v.module_list(MODULES)
    out = console.export_text()
    assert all(m.name in out for m in MODULES)
