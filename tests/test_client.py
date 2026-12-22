import json

import pytest
from conftest import HTML, make_scope

from webhawk import USER_AGENT
from webhawk.client import (
    MAX_BODY,
    BudgetExhausted,
    Client,
    MethodNotAllowed,
    RequestFailed,
    RequestLog,
)
from webhawk.scope import Limits, OutOfScope


def redirect(location, status=302):
    return lambda request: (status, HTML, "", {"Location": location})


def test_out_of_scope_sends_nothing(serve):
    target, other = serve("cible"), serve("autre")
    client = Client(make_scope(target))
    with pytest.raises(OutOfScope):
        client.get(other.url)
    assert other.requests == []
    assert client.used == 0


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_out_of_scope_is_not_followed(serve, status):
    other = serve("autre")
    target = serve(redirect(other.url + "/vol", status))
    response = Client(make_scope(target)).get(target.url)
    assert response.blocked_redirect == other.url + "/vol"
    assert other.requests == []


def test_redirect_chain_checks_every_hop(serve):
    other = serve("autre")

    def app(request):
        next_url = {"/": "/a", "/a": other.url}.get(request.path)
        return 302, HTML, "", {"Location": next_url}

    target = serve(app)
    response = Client(make_scope(target)).get(target.url + "/")
    assert [r.path for r in target.requests] == ["/", "/a"]
    assert response.blocked_redirect == other.url
    assert other.requests == []


def test_redirect_to_risky_path_is_not_followed(serve):
    target = serve(redirect("/logout"))
    assert Client(make_scope(target)).get(target.url).blocked_redirect.endswith("/logout")
    assert len(target.requests) == 1


def test_redirect_in_scope_is_followed(serve):
    target = serve(
        lambda r: (302, HTML, "", {"Location": "/fin"}) if r.path == "/" else (200, HTML, "ok")
    )
    response = Client(make_scope(target)).get(target.url + "/")
    assert (response.text, response.url) == ("ok", target.url + "/fin")


def test_redirect_loop_stops(serve):
    target = serve(redirect("/"))
    with pytest.raises(RequestFailed):
        Client(make_scope(target)).get(target.url)
    assert len(target.requests) == 6


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "TRACE"])
def test_writing_methods_are_refused(serve, method):
    target = serve("x")
    with pytest.raises(MethodNotAllowed):
        Client(make_scope(target)).request(method, target.url)
    assert target.requests == []


def test_allow_forms_only_adds_post(serve):
    target = serve("x")
    client = Client(make_scope(target), allow_forms=True)
    client.request("POST", target.url, data=[("a", "1")])
    with pytest.raises(MethodNotAllowed):
        client.request("DELETE", target.url)
    assert [r.method for r in target.requests] == ["POST"]


def test_budget(serve):
    target = serve("x")
    client = Client(make_scope(target, limits=Limits(100_000, 3, 5)))
    for _ in range(3):
        client.get(target.url)
    with pytest.raises(BudgetExhausted):
        client.get(target.url)
    assert len(target.requests) == 3


def test_rate_limit(serve):
    target = serve("x")
    now, pauses = [0.0], []

    def sleep(seconds):
        pauses.append(round(seconds, 3))
        now[0] += seconds

    scope = make_scope(target, limits=Limits(4, 100, 5))
    client = Client(scope, clock=lambda: now[0], sleep=sleep)
    for _ in range(4):
        client.get(target.url)
    assert pauses == [0.25, 0.25, 0.25]


def test_identifiable_user_agent_and_no_netrc(serve, tmp_path, monkeypatch):
    netrc = tmp_path / "netrc"
    netrc.write_text("machine 127.0.0.1 login moi password secret\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    target = serve("x")
    Client(make_scope(target)).get(target.url)
    headers = target.requests[0].headers
    assert headers["User-Agent"] == USER_AGENT
    assert USER_AGENT.startswith("WebHawk/")
    assert "Authorization" not in headers


def test_dry_run_sends_nothing(serve):
    target = serve("x")
    client = Client(make_scope(target, port_scan=True), dry_run=True)
    assert client.get(target.url).simulated
    assert client.tcp_open("127.0.0.1", target.port) is False
    assert target.requests == []
    assert client.log.counts == {"dry_run": 2}


def test_body_is_capped(serve):
    target = serve("a" * (MAX_BODY + 10))
    response = Client(make_scope(target)).get(target.url)
    assert response.truncated
    assert len(response.text) == MAX_BODY


def test_log_records_and_redacts(serve, tmp_path):
    target = serve("x")
    path = tmp_path / "log.jsonl"
    client = Client(make_scope(target), log=RequestLog(path))
    client.get(target.url + "/a?token=tres-secret&page=2")
    with pytest.raises(OutOfScope):
        client.get("https://evil.test/")
    client.close()
    text = path.read_text()
    entries = [json.loads(line) for line in text.splitlines()]
    assert [e["outcome"] for e in entries] == ["sent", "blocked_scope"]
    assert "tres-secret" not in text
    assert "page=2" in text
    assert path.stat().st_mode & 0o077 == 0
