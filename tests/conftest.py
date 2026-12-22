from __future__ import annotations

import datetime as dt
import socket
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from webhawk.client import Client
from webhawk.runner import run_scan
from webhawk.scope import HostRule, Limits, Scope

HTML = "text/html; charset=utf-8"


@pytest.fixture(autouse=True)
def only_localhost(monkeypatch):
    """Filet de sécurité : la suite de tests ne peut contacter que cette machine."""
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    real = socket.socket.connect

    def connect(self, address):
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1"):
            raise AssertionError(f"connexion externe interdite dans les tests : {address}")
        return real(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)


@dataclass
class Request:
    method: str
    path: str
    query: dict[str, list[str]]
    form: dict[str, list[str]]
    headers: dict[str, str]
    raw: str
    body: str

    def value(self, name: str) -> str:
        return (self.form.get(name) or self.query.get(name) or [""])[0]


@dataclass
class Server:
    url: str
    port: int
    requests: list[Request] = field(default_factory=list)


@pytest.fixture
def serve():
    """Démarre un serveur local. L'application renvoie (code, type, corps[, en-têtes])."""
    running = []

    def start(app: Callable[[Request], tuple] | str) -> Server:
        handler_app = app if callable(app) else lambda request: (200, HTML, app)

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                parts = urlsplit(self.path)
                request = Request(
                    self.command,
                    parts.path,
                    parse_qs(parts.query, keep_blank_values=True),
                    parse_qs(body, keep_blank_values=True),
                    dict(self.headers),
                    self.path,
                    body,
                )
                server.requests.append(request)
                status, content_type, content, *rest = handler_app(request)
                payload = content.encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                for name, value in (rest[0] if rest else {}).items():
                    self.send_header(name, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_POST = do_HEAD = handle_any

            def log_message(self, *args):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        httpd.daemon_threads = True
        server = Server(f"http://127.0.0.1:{httpd.server_port}", httpd.server_port)
        threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        running.append(httpd)
        return server

    yield start
    for httpd in running:
        httpd.shutdown()
        httpd.server_close()


def make_scope(*servers: Server, **overrides) -> Scope:
    values = {
        "reference": "TEST-1",
        "authorized_by": "Tests",
        "valid_until": dt.date.max,
        "domains": tuple(HostRule("127.0.0.1", s.port) for s in servers),
        "limits": Limits(requests_per_second=100_000, max_requests=2000, timeout_seconds=5),
    }
    return Scope(**(values | overrides))


@pytest.fixture
def scan():
    clients = []

    def go(
        server,
        *modules,
        active=True,
        allow_forms=False,
        path="/",
        scope=None,
        done=None,
        previous=(),
        **options,
    ):
        resume = {"done": done, "previous": previous}
        client = Client(scope or make_scope(server), allow_forms=allow_forms, **options)
        clients.append(client)
        return run_scan(client, server.url + path, modules, active=active, **resume)

    yield go
    for client in clients:
        client.close()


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
