import json

import pytest
from conftest import make_scope

from webhawk.auth import Account, load_accounts
from webhawk.cli import main
from webhawk.client import Client, RequestLog
from webhawk.scope import ScopeError

ALICE = Account("alice", (("Authorization", "Bearer alice-secret-123"),), (("sid", "s3cr3t"),))
BOB = Account("bob", (), (("sid", "bob-cookie"),))


def write(tmp_path, text):
    path = tmp_path / "auth.toml"
    path.write_text(text)
    return path


def test_load_accounts(tmp_path):
    path = write(
        tmp_path,
        '[[account]]\nname = "alice"\nheaders = { Authorization = "Bearer x" }\n'
        'marker = "alice@test.local"\nown = ["/orders/1"]\n'
        '[[account]]\nname = "bob"\ncookies = { sid = "y" }\n',
    )
    alice, bob = load_accounts(path)
    assert alice.request_headers() == {"Authorization": "Bearer x"}
    assert alice.own == ("/orders/1",)
    assert bob.request_headers() == {"Cookie": "sid=y"}


@pytest.mark.parametrize(
    "text",
    [
        "",
        '[[account]]\nname = "a"\n',  # ni en-tête ni cookie
        '[[account]]\nname = "a"\nheaders = { Host = "evil.test" }\n',
        '[[account]]\nname = "a"\nheaders = { X = "a\\r\\nInjected: 1" }\n',
        '[[account]]\nname = "a"\ncookies = { s = "1" }\n'
        '[[account]]\nname = "a"\ncookies = { s = "2" }\n',
        '[[account]]\nname = "a"\ncookies = { s = "1" }\nown = ["http://ailleurs.test/"]\n',
        '[[account]]\nname = "a"\ncookies = { s = "1" }\nmarker = "ab"\n',
        '[[account]]\nname = "a"\ncookies = { s = "1" }\npassword = "x"\n',
    ],
)
def test_invalid_auth_files_are_refused(tmp_path, text):
    with pytest.raises(ScopeError):
        load_accounts(write(tmp_path, text))


def test_each_identity_sends_only_its_own_credentials(serve):
    server = serve(lambda r: (200, "text/html", "ok", {"Set-Cookie": "fresh=1"}))
    client = Client(make_scope(server), accounts=[ALICE, BOB])
    client.get(server.url + "/a")  # alice, compte par défaut
    client.get(server.url + "/b", account=BOB)
    client.get(server.url + "/c", account=None)  # anonyme
    client.get(server.url + "/d")
    a, b, c, d = (r.headers for r in server.requests)
    assert a["Authorization"] == "Bearer alice-secret-123" and "sid=s3cr3t" in a["Cookie"]
    assert "Authorization" not in b and b["Cookie"] == "sid=bob-cookie"
    assert "Authorization" not in c and "Cookie" not in c
    # Le cookie reçu par alice reste chez alice.
    assert "fresh=1" in d["Cookie"] and "fresh" not in server.requests[1].headers.get("Cookie", "")
    client.close()


def test_credentials_never_reach_report_or_log(serve, tmp_path, scope_file):
    server = serve("<p>ok</p>")
    auth = write(
        tmp_path,
        '[[account]]\nname = "alice"\nheaders = { Authorization = "Bearer topsecret-777" }\n'
        'cookies = { sid = "cookie-888" }\n',
    )
    out = tmp_path / "o"
    code = main(
        [
            "scan",
            server.url,
            "--scope",
            scope_file(server.port),
            "--all",
            "--auth",
            str(auth),
            "--output",
            str(out),
        ]
    )
    assert code in (0, 1)
    assert server.requests[0].headers["Authorization"] == "Bearer topsecret-777"
    report = next(out.glob("*.json"))
    log = next(out.glob("*.jsonl"))
    for path in (report, log):
        text = path.read_text()
        assert "topsecret" not in text and "cookie-888" not in text
    assert json.loads(report.read_text())["scan"]["accounts"] == ["alice"]


def test_log_has_no_headers(tmp_path, serve):
    server = serve("ok")
    log = RequestLog(tmp_path / "l.jsonl")
    client = Client(make_scope(server), log=log, accounts=[ALICE])
    client.get(server.url)
    client.close()
    assert "alice-secret" not in (tmp_path / "l.jsonl").read_text()
