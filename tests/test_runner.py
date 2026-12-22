import json

import pytest
from conftest import HTML, make_scope

from webhawk.client import Client
from webhawk.modules import MODULES
from webhawk.modules.headers import Headers
from webhawk.modules.sqli import Sqli
from webhawk.plugin import Module
from webhawk.report import build_report, write_report
from webhawk.runner import run_scan
from webhawk.scope import Limits


class Broken(Module):
    name, summary = "broken", ""

    def run(self, ctx):
        raise ValueError("password=hunter2 invalide")
        yield


class Stop(Module):
    name, summary = "stop", ""

    def run(self, ctx):
        yield from Headers().run(ctx)
        raise KeyboardInterrupt


def statuses(result):
    return [m.status.value for m in result.modules]


def test_failure_is_isolated_and_reported(serve, scan):
    result = scan(serve("x"), Broken, Headers)
    assert statuses(result) == ["failed", "completed"]
    assert result.findings
    assert result.incomplete
    assert "ValueError" in result.modules[0].detail
    assert "hunter2" not in result.modules[0].detail


def test_audit_h1_relative_link_does_not_stop_the_scan(serve, scan):
    server = serve(
        lambda r: (200, HTML, '<a href="/item?id=5">x</a>') if r.path == "/" else (404, HTML, "")
    )
    result = scan(server, *MODULES)
    assert not result.incomplete
    assert len(result.modules) == len(MODULES)


def test_interrupt_keeps_findings(serve, scan):
    result = scan(serve("x"), Stop, Headers)
    assert result.interrupted
    assert result.findings
    assert statuses(result) == ["stopped", "stopped"]


def test_budget_stops_cleanly(serve, scan):
    server = serve('<a href="/go?a=1&b=2">x</a>')
    result = scan(server, Sqli, Headers, scope=make_scope(server, limits=Limits(100_000, 3, 5)))
    assert statuses(result) == ["stopped", "stopped"]
    assert len(server.requests) == 3


@pytest.mark.parametrize("status", [404, 500])
def test_unusable_start_page_is_a_failure(serve, scan, status):
    result = scan(serve(lambda r: (status, HTML, "x")), Headers)
    assert statuses(result) == ["failed"]


def test_throttled_target_is_not_declared_healthy(serve, scan):
    page = '<a href="/go?q=1">x</a>'
    server = serve(lambda r: (200, HTML, page) if r.path == "/" else (429, HTML, ""))
    assert statuses(scan(server, Sqli)) == ["partial"]


def test_report_is_complete_and_private(serve, tmp_path):
    server = serve(lambda r: (200, HTML, "x", {"Set-Cookie": "session=abc123"}))
    client = Client(make_scope(server))
    path = tmp_path / "r.json"
    snapshots = []

    def update(result):
        write_report(path, build_report(result, client))
        snapshots.append(json.loads(path.read_text()))

    run_scan(client, server.url + "/?token=tres-secret", [Headers, Broken], on_update=update)
    assert snapshots[0]["scan"]["incomplete"] is True
    report = snapshots[-1]
    assert report["authorization"]["reference"] == "TEST-1"
    assert [m["status"] for m in report["modules"]] == ["completed", "failed"]
    assert report["findings"][0]["id"].startswith("WH-")
    assert "tres-secret" not in path.read_text()
    assert "abc123" not in path.read_text()
    assert path.stat().st_mode & 0o077 == 0


def test_finding_id_is_stable(serve, scan):
    server = serve("x")
    first = {f.id for f in scan(server, Headers).findings}
    assert first == {f.id for f in scan(server, Headers).findings}


def test_resume_skips_completed_modules_and_keeps_findings(serve, scan):
    from webhawk.runner import ModuleResult, Status

    server = serve("x")
    first = scan(server, Stop, Headers)
    assert first.interrupted
    done = {"headers": ModuleResult("headers", Status.COMPLETED, "", 1)}
    resumed = scan(server, Headers, Sqli, done=done, previous=first.findings)
    # Headers n'est pas relancé, ses constats sont conservés.
    assert resumed.modules[0] is done["headers"]
    assert {f.id for f in first.findings} <= {f.id for f in resumed.findings}
    assert resumed.modules[1].name == "sqli"
