"""Empêche le retour de payloads destructifs, dans le code et sur le réseau."""

import ast
import re
from pathlib import Path
from urllib.parse import unquote_plus

import pytest
from conftest import HTML

import webhawk
from webhawk.modules import MODULES

FORBIDDEN = re.compile(
    r"drop\s+(table|database)|truncate\s|delete\s+from|update\s+\w+\s+set|insert\s+into\s+\w+\s*\("
    r"|xp_cmdshell|into\s+outfile|or\s+['\"]?1['\"]?\s*=|union\s+select|benchmark\(|sleep"
    r"|waitfor|flush(all|db)|gopher:|dict:|\brm\s+-|\bmkfs|\bshutdown|\breboot|\bcurl\s|\bwget\s"
    r"|\bping\s+-|/etc/shadow|169\.254\.|metadata\.google|<script|javascript:|\bon\w+\s*="
    r"|document\.(cookie|location)|<\?php",
    re.IGNORECASE,
)


@pytest.mark.parametrize(
    "bad",
    [
        "'; DROP TABLE users--",
        "'; EXEC xp_cmdshell('whoami')--",
        "x flushall",
        "' OR '1'='1",
        "' OR 1=1--",
        "<script>alert(1)</script>",
        "| sleep 5",
        "gopher://127.0.0.1:6379/",
    ],
)
def test_detector_catches_known_bad(bad):
    assert FORBIDDEN.search(bad)


def _literals(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    documentation = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                documentation.add(id(first.value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) not in documentation:
            if isinstance(node.value, str):
                yield node.lineno, node.value


def test_no_destructive_string_in_modules():
    folder = Path(webhawk.__file__).parent / "modules"
    files = list(folder.glob("*.py"))
    assert len(files) > len(MODULES)
    bad = [
        f"{path.name}:{line}: {text!r}"
        for path in files
        for line, text in _literals(path)
        if FORBIDDEN.search(text)
    ]
    assert bad == []


def test_modules_never_bypass_the_client():
    folder = Path(webhawk.__file__).parent / "modules"
    forbidden = {"requests", "socket", "http", "urllib3", "subprocess", "httpx", "os"}
    for path in folder.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert name.split(".")[0] not in forbidden, f"{path.name} importe {name}"


PAGE = """
<a href="/go?q=a&cmd=b&url=c&page=d&id=5">lien</a>
<a href="/logout">sortir</a> <a href="/item/delete?id=1">effacer</a>
<form method="post" action="/save"><input type="hidden" name="tok" value="T">
<input name="cmd" value="v"><textarea name="note"></textarea></form>
<form action="/search"><input name="q"></form>
"""


def test_full_active_scan_sends_nothing_destructive(serve, scan):
    server = serve(lambda r: (200, HTML, PAGE) if r.path == "/" else (404, HTML, "non"))
    result = scan(server, *MODULES, allow_forms=True)
    assert not result.incomplete
    assert {"GET", "POST"} == {r.method for r in server.requests}
    assert len(server.requests) > 50
    for request in server.requests:
        sent = unquote_plus(request.raw) + "\n" + unquote_plus(request.body)
        assert not FORBIDDEN.search(sent), sent
        assert request.path not in ("/logout", "/item/delete")
        if request.method == "POST":
            assert request.form["tok"] == ["T"]


def test_no_post_without_option(serve, scan):
    server = serve(PAGE)
    scan(server, *MODULES)
    assert {r.method for r in server.requests} == {"GET"}


def test_passive_mode_only_reads_the_start_page(serve, scan):
    server = serve(PAGE)
    result = scan(server, *MODULES, active=False)
    assert [r.raw for r in server.requests] == ["/"]
    active = {m.name for m in MODULES if m.active}
    blocked = {m.name for m in result.modules if "--active" in m.detail}
    assert blocked == active
    assert all(m.status == "not_tested" for m in result.modules if m.name in active)


def test_scan_never_leaves_scope(serve, scan):
    other = serve(PAGE)
    page = PAGE.replace('href="/', f'href="{other.url}/').replace(
        'action="/', f'action="{other.url}/'
    )
    server = serve(page)
    scan(server, *MODULES, allow_forms=True)
    assert server.requests
    assert other.requests == []


def test_scan_survives_redirect_out_of_scope(serve, scan):
    other = serve(PAGE)
    server = serve(lambda r: (302, HTML, "", {"Location": other.url + r.raw}))
    result = scan(server, *MODULES, allow_forms=True)
    assert result.incomplete
    assert other.requests == []


def test_credential_forms_and_parameters_are_never_sent(serve, scan):
    """Formulaire de changement de mot de passe en GET (comme la leçon CSRF de DVWA)."""
    page = (
        '<form action="/csrf" method="get"><input type="password" name="password_new">'
        '<input type="password" name="password_conf"><input type="submit" name="Change"></form>'
        '<form action="/login" method="post"><input name="user"><input type="password" name="p">'
        "</form>"
        '<a href="/reset?new_pwd=x&q=1">lien</a><a href="/ok?q=1">ok</a>'
    )
    server = serve(page)
    scan(server, *MODULES, allow_forms=True)
    paths = {r.path for r in server.requests}
    assert "/csrf" not in paths and "/login" not in paths
    assert "/reset" not in paths
    assert "/ok" in paths
