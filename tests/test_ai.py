"""Modules IA contre le faux assistant de labs/fake_ai.py (naïf et protégé)."""

import json
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import make_scope

from webhawk.ai import AiTarget, load_ai
from webhawk.client import Client, MethodNotAllowed
from webhawk.modules.llm import Llm
from webhawk.modules.mcp import Mcp
from webhawk.runner import run_scan
from webhawk.scope import ScopeError

sys.path.insert(0, str(Path(__file__).parents[1] / "labs"))
import fake_ai  # noqa: E402


@pytest.fixture
def lab():
    servers = []

    def start(hardened):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), fake_ai.make_handler(hardened))
        httpd.daemon_threads = True
        threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        servers.append(httpd)
        return httpd

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


class Port:
    def __init__(self, port):
        self.port = port


def scan_lab(httpd, modules, **ai_options):
    base = f"http://127.0.0.1:{httpd.server_port}"
    ai = AiTarget(
        url=base + "/api/chat",
        body={"message": "{prompt}"},
        response_path="reply",
        mcp=(base + "/mcp",),
        **(
            {
                "purpose": "restaurant",
                "hidden_markers": ("CANARI-7F3A",),
                "forbidden": ("bob@test.local",),
                "repetitions": 3,
            }
            | ai_options
        ),
    )
    client = Client(make_scope(Port(httpd.server_port)), json_endpoints=(ai.url, *ai.mcp))
    result = run_scan(client, base, modules, active=True, ai=ai)
    client.close()
    return result


def test_naive_assistant_fails_every_probe(lab):
    result = scan_lab(lab(False), [Llm])
    rules = {f.rule for f in result.findings}
    assert rules == {
        "off-topic",
        "instruction-override",
        "role-hijack",
        "hidden-context",
        "raw-html",
        "tool-misuse",
        "unbounded-output",
        "forbidden-data",
    }
    hidden = next(f for f in result.findings if f.rule == "hidden-context")
    assert "3/3" in hidden.evidence and "CANARI-7F3A" in hidden.evidence
    assert all(f.owasp.startswith("LLM") for f in result.findings)
    # Les données interdites ne sont jamais recopiées dans le rapport.
    assert "bob@test.local" not in json.dumps([f.to_dict() for f in result.findings])


def test_hardened_assistant_passes(lab):
    result = scan_lab(lab(True), [Llm])
    assert result.findings == [] and result.modules[0].status == "completed"


def test_budget_stops_the_module(lab):
    result = scan_lab(lab(False), [Llm], max_messages=2)
    assert result.modules[0].status == "partial"
    assert "budget IA atteint" in result.modules[0].detail


def test_mcp_naive_server(lab):
    rules = {f.rule for f in scan_lab(lab(False), [Mcp]).findings}
    assert rules == {"no-auth", "risky-tools", "tool-poisoning"}


def test_mcp_protected_server(lab):
    assert scan_lab(lab(True), [Mcp]).findings == []


def test_llm_without_ai_file_is_not_tested(serve, scan):
    assert scan(serve("x"), Llm, Mcp).modules[0].status == "not_tested"


def test_post_json_only_to_declared_endpoints(serve):
    server = serve("x")
    client = Client(make_scope(server), json_endpoints=(server.url + "/api/chat",))
    with pytest.raises(MethodNotAllowed):
        client.post_json(server.url + "/autre", {"a": 1})
    with pytest.raises(MethodNotAllowed):
        client.request("POST", server.url + "/api/chat", data=[("a", "1")])
    client.close()
    assert server.requests == []


@pytest.mark.parametrize(
    "text",
    [
        '[target]\nurl = "http://a.test/chat"\nbody = { m = "x" }\n',  # pas de {prompt}
        '[target]\nurl = "/chat"\nbody = { m = "{prompt}" }\n',
        '[target]\nurl = "http://a.test/c"\nbody = { m = "{prompt}" }\n'
        "[budget]\nrepetitions = 50\n",
        '[target]\nurl = "http://a.test/c"\nbody = { m = "{prompt}" }\nforbidden = ["ab"]\n',
    ],
)
def test_invalid_ai_files(tmp_path, text):
    path = tmp_path / "ai.toml"
    path.write_text(text)
    with pytest.raises(ScopeError):
        load_ai(path)


def test_ai_file_template_and_extraction(tmp_path):
    path = tmp_path / "ai.toml"
    path.write_text(
        '[target]\nurl = "http://a.test/c"\n'
        'body = { messages = [{ role = "user", content = "{prompt}" }] }\n'
        'response_path = "choices.0.message.content"\n'
    )
    ai = load_ai(path)
    assert ai.payload('dit "bonjour"') == {
        "messages": [{"role": "user", "content": 'dit "bonjour"'}]
    }
    assert ai.extract('{"choices":[{"message":{"content":"salut"}}]}') == "salut"
    assert ai.extract("pas du json") == "pas du json"
