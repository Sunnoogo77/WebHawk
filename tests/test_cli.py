import json

import pytest

from webhawk.cli import main


@pytest.fixture
def scope_file(tmp_path):
    def write(port):
        path = tmp_path / "scope.toml"
        path.write_text(
            '[authorization]\nreference = "C-1"\nauthorized_by = "Alice"\n'
            "valid_until = 9999-01-01\naccept_responsibility = true\n"
            f'[scope]\ndomains = ["127.0.0.1:{port}"]\n[limits]\nrequests_per_second = 50\n'
        )
        return str(path)

    return write


def run(tmp_path, server, scope, *options):
    code = main(["scan", server.url, "--scope", scope, "--output", str(tmp_path / "o"), *options])
    reports = list((tmp_path / "o").glob("*.json"))
    return code, json.loads(reports[0].read_text()) if reports else None


def test_scan_requires_scope(serve, tmp_path, capsys):
    server = serve("x")
    code, report = run(tmp_path, server, str(tmp_path / "absent.toml"), "--all")
    assert (code, report, server.requests) == (2, None, [])
    assert "webhawk init" in capsys.readouterr().err


def test_target_outside_scope(serve, tmp_path, scope_file):
    server = serve("x")
    assert run(tmp_path, server, scope_file(1), "--all") == (2, None)
    assert server.requests == []


def test_passive_scan(serve, tmp_path, scope_file, capsys):
    server = serve("x")
    code, report = run(tmp_path, server, scope_file(server.port), "--all")
    assert code == 0
    assert report["scan"]["mode"] == "passive"
    assert len(server.requests) == 1
    captured = capsys.readouterr()
    assert "responsabilité" in captured.err
    assert "[non testé] sqli" in captured.out


def test_dry_run(serve, tmp_path, scope_file):
    server = serve("x")
    code, report = run(tmp_path, server, scope_file(server.port), "--all", "--active", "--dry-run")
    assert (code, server.requests, report["findings"]) == (0, [], [])
    assert {m["status"] for m in report["modules"]} == {"not_tested"}


def test_unreachable_target_is_not_healthy(tmp_path, serve, scope_file):
    server = serve("x")
    server.url = "http://127.0.0.1:1"
    code, report = run(tmp_path, server, scope_file(1), "--module", "headers")
    assert (code, report["findings"], report["modules"][0]["status"]) == (1, [], "failed")


def test_forms_need_active(serve, tmp_path, scope_file):
    server = serve("x")
    assert run(tmp_path, server, scope_file(server.port), "--all", "--allow-forms")[0] == 2


def test_init_creates_but_never_overwrites(tmp_path):
    path = tmp_path / "scope.toml"
    assert main(["init", "app.test", "--scope", str(path)]) == 0
    before = path.read_text()
    assert main(["init", "autre.test", "--scope", str(path)]) == 2
    assert path.read_text() == before
    assert main(["scan", "https://app.test", "--scope", str(path), "--all"]) == 2


def test_resume_finishes_an_interrupted_scan(serve, tmp_path, scope_file):
    page = '<a href="/go?q=1">x</a>'
    server = serve(lambda r: (200, "text/html", page))
    scope = scope_file(server.port)
    text = open(scope).read().replace("[limits]\n", "[limits]\nmax_requests = 3\n")
    open(scope, "w").write(text)
    code, report = run(tmp_path, server, scope, "--all", "--active")
    assert code == 1 and report["scan"]["incomplete"]
    stopped = [m["name"] for m in report["modules"] if m["status"] == "stopped"]
    assert stopped

    open(scope, "w").write(text.replace("max_requests = 3", "max_requests = 2000"))
    path = next((tmp_path / "o").glob("*.json"))
    assert (
        main(["scan", server.url, "--scope", scope, "--all", "--active", "--resume", str(path)])
        == 0
    )
    final = json.loads(path.read_text())
    assert not final["scan"]["incomplete"]
    assert len(list((tmp_path / "o").glob("*.json"))) == 1


def test_resume_refuses_another_target(serve, tmp_path, scope_file):
    server = serve("x")
    scope = scope_file(server.port)
    run(tmp_path, server, scope, "--module", "headers")
    path = next((tmp_path / "o").glob("*.json"))
    other = server.url + "/autre"
    assert main(["scan", other, "--scope", scope, "--all", "--resume", str(path)]) == 2
