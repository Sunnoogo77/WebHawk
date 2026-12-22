"""Pour chaque module : un cas vulnérable et un cas sain."""

import html
import json
import re

import pytest
from conftest import HTML, make_scope

from webhawk.modules.csrf import Csrf
from webhawk.modules.files import Files
from webhawk.modules.headers import Headers
from webhawk.modules.idor import Idor
from webhawk.modules.lfi import Lfi
from webhawk.modules.ports import PORTS, Ports
from webhawk.modules.rce import Rce
from webhawk.modules.sqli import Sqli
from webhawk.modules.ssrf import Ssrf
from webhawk.modules.xss import Xss


def app(answer, link="/go?q=a"):
    def handle(request):
        if request.path == "/":
            return 200, HTML, f'<a href="{link}">x</a>'
        result = answer(request)
        return result if isinstance(result, tuple) else (200, HTML, result)

    return handle


def test_xss_vulnerable(serve, scan):
    server = serve(app(lambda r: f"<p>{r.value('q')}</p>"))
    (found,) = scan(server, Xss).findings
    assert (found.parameter, found.severity) == ("q", "high")


@pytest.mark.parametrize(
    "answer",
    [
        lambda r: f"<p>{html.escape(r.value('q'))}</p>",
        lambda r: (200, "application/json", json.dumps({"q": r.value("q")})),
        lambda r: "fixe",
    ],
)
def test_xss_healthy(serve, scan, answer):
    result = scan(serve(app(answer)), Xss)
    assert result.findings == []
    assert result.modules[0].status == "completed"


def test_xss_in_form_with_token_and_textarea(serve, scan):
    form = (
        '<form method="post" action="/p"><input type="hidden" name="tok" value="T">'
        '<textarea name="c">x</textarea></form>'
    )

    def handle(request):
        if request.method == "GET":
            return 200, HTML, form
        ok = request.value("tok") == "T"
        return (200, HTML, request.value("c")) if ok else (403, HTML, "refus")

    server = serve(handle)
    (found,) = scan(server, Xss, allow_forms=True).findings
    assert found.parameter == "c"
    assert scan(server, Xss).modules[0].status == "not_tested"


SQL_ERROR = "You have an error in your SQL syntax; check the manual"


def _concatenated_query(request):
    """Comme une requête construite par concaténation : un guillemet impair la casse."""
    return SQL_ERROR if request.value("q").count("'") % 2 else "ok"


def test_sqli_vulnerable(serve, scan):
    (found,) = scan(serve(app(_concatenated_query)), Sqli).findings
    assert (found.cwe, found.confidence) == ("CWE-89", "confirmed")


@pytest.mark.parametrize("text", ["ok", "PHP Fatal error : guide", SQL_ERROR])
def test_sqli_healthy(serve, scan, text):
    assert scan(serve(app(lambda r: text)), Sqli).findings == []


def test_lfi_vulnerable_without_copying_content(serve, scan):
    content = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh"
    server = serve(app(lambda r: content if "etc/passwd" in r.value("q") else "ok"))
    (found,) = scan(server, Lfi).findings
    assert found.confidence == "confirmed"
    assert "alice" not in str(found.to_dict())


@pytest.mark.parametrize("text", ["Shop on line", "root: section", "root:x:0:0:doc"])
def test_lfi_healthy(serve, scan, text):
    assert scan(serve(app(lambda r: text)), Lfi).findings == []


def _shell(request):
    match = re.search(r"[;|]echo wh\$\(\((\d+)\*(\d+)\)\)", request.value("cmd"))
    return f"wh{int(match[1]) * int(match[2])}" if match else "ok"


def test_rce_vulnerable(serve, scan):
    (found,) = scan(serve(app(_shell, "/go?cmd=a")), Rce).findings
    assert (found.severity, found.confidence) == ("critical", "confirmed")


@pytest.mark.parametrize("answer", [lambda r: r.value("cmd"), lambda r: "Linux uid=3"])
def test_rce_healthy(serve, scan, answer):
    result = scan(serve(app(answer, "/go?cmd=a")), Rce)
    assert result.findings == []
    assert result.modules[0].status == "completed"


def test_files_vulnerable_without_copying_content(serve, scan):
    def handle(request):
        if request.path == "/.env":
            return 200, "text/plain", "DB_PASSWORD=hunter2\n"
        return 404, HTML, "non"

    (found,) = scan(serve(handle), Files).findings
    assert found.url.endswith("/.env")
    assert "hunter2" not in str(found.to_dict())


@pytest.mark.parametrize(
    "page",
    ["<div id=root></div>", "<p>password secret api_key</p>", "APP_NAME=demo\npassword: x"],
)
def test_files_healthy_single_page_app(serve, scan, page):
    result = scan(serve(page), Files)
    assert result.findings == []
    assert result.modules[0].status == "completed"


GOOD = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def test_headers_vulnerable(serve, scan):
    rules = {f.rule for f in scan(serve("x"), Headers).findings}
    assert rules == {"csp", "framing", "nosniff", "referrer"}


def test_headers_healthy(serve, scan):
    assert scan(serve(lambda r: (200, HTML, "x", GOOD)), Headers).findings == []


def test_csrf_vulnerable(serve, scan):
    server = serve("<form method=post action=/x><input name=mail></form>")
    (found,) = scan(server, Csrf).findings
    assert found.confidence == "tentative"


@pytest.mark.parametrize(
    ("page", "status"),
    [
        ("<form method=post><input name=csrfmiddlewaretoken value=a></form>", "completed"),
        ("<form action=/s><input name=q></form>", "not_tested"),
        ("rien", "not_tested"),
    ],
)
def test_csrf_healthy(serve, scan, page, status):
    result = scan(serve(page), Csrf)
    assert (result.findings, result.modules[0].status) == ([], status)


def test_idor_lists_candidates_without_requesting_them(serve, scan):
    server = serve('<a href="/item?user_id=5">x</a><a href="/video?v=guide">y</a>')
    (found,) = scan(server, Idor).findings
    assert (found.parameter, found.severity) == ("user_id", "info")
    assert [r.raw for r in server.requests] == ["/"]


def test_ssrf_lists_candidates_without_injecting(serve, scan):
    server = serve('<a href="/go?url=http://a.test&q=1">x</a>')
    (found,) = scan(server, Ssrf, active=False).findings
    assert found.parameter == "url"
    assert [r.raw for r in server.requests] == ["/"]
    # En mode actif, l'exploration peut lire le lien, mais jamais changer la valeur.
    scan(server, Ssrf)
    sent = [r.value("url") for r in server.requests if r.path == "/go"]
    assert sent and set(sent) == {"http://a.test"}


def test_idor_healthy(serve, scan):
    server = serve('<a href="/video?v=guide">y</a><a href="/page?lang=fr">z</a>')
    assert scan(server, Idor).findings == []


def test_ssrf_healthy(serve, scan):
    server = serve('<a href="/go?q=chat&page=2">x</a>')
    assert scan(server, Ssrf).findings == []


def test_ports(serve, scan, monkeypatch):
    server = serve("x")
    monkeypatch.setitem(PORTS, server.port, "test")
    assert scan(server, Ports).modules[0].status == "not_tested"
    result = scan(server, Ports, scope=make_scope(server, port_scan=True))
    assert f"open-{server.port}" in {f.rule for f in result.findings}


def test_ports_healthy(serve, scan, monkeypatch):
    """Aucun port de la liste n'est ouvert : aucun constat."""
    server = serve("x")
    monkeypatch.setattr("webhawk.modules.ports.PORTS", {1: "fermé"})
    result = scan(server, Ports, scope=make_scope(server, port_scan=True))
    assert result.findings == []


# --- Confirmation : un signal isolé ne suffit pas -------------------------------


def test_xss_flaky_reflection_is_not_reported(serve, scan):
    """La première balise revient (cache, hasard), la seconde non : pas de constat."""
    calls = {"n": 0}

    def answer(request):
        calls["n"] += 1
        return f"<p>{request.value('q')}</p>" if calls["n"] == 2 else "<p>fixe</p>"

    assert scan(serve(app(answer)), Xss).findings == []


def test_sqli_error_on_any_quote_is_not_reported(serve, scan):
    """Une page qui affiche l'erreur même pour '' (forme échappée) ne prouve rien."""
    server = serve(app(lambda r: SQL_ERROR if "'" in r.value("q") else "ok"))
    # Le guillemet doublé contient aussi « ' » : l'erreur apparaît, donc rejet.
    assert scan(server, Sqli).findings == []


def test_rce_needs_two_correct_calculations(serve, scan):
    calls = {"n": 0}

    def answer(request):
        calls["n"] += 1
        return _shell(request) if calls["n"] <= 2 else "ok"

    assert scan(serve(app(answer, "/go?cmd=a")), Rce).findings == []


def test_form_sends_the_clicked_button_but_never_injects_it():
    from webhawk.client import Response
    from webhawk.surface import parse_forms

    html = (
        '<form method="post" action="/x"><input name="ip">'
        '<input type="submit" name="Submit" value="Go"><button name="other">b</button></form>'
    )
    page = Response("http://a.test/", 200, {"Content-Type": "text/html"}, html)
    (form,) = parse_forms(page)
    assert form.fields == (("ip", ""), ("Submit", "Go"))
    assert form.hidden == {"Submit"}


def test_sqli_recognises_hsqldb_errors(serve, scan):
    def answer(request):
        broken = request.value("q").count("'") % 2
        return '{"output": "malformed string: \'"}' if broken else '{"output": ""}'

    (found,) = scan(serve(app(answer)), Sqli).findings
    assert found.rule == "error-based"
