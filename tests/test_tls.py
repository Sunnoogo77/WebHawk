"""Le certificat est vérifié par défaut, y compris avec REQUESTS_CA_BUNDLE défini."""

import http.server
import shutil
import ssl
import subprocess
import threading

import pytest
from conftest import Server, make_scope

from webhawk.client import Client, RequestFailed

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl absent")


@pytest.fixture
def self_signed(tmp_path):
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
    yield Server(f"https://127.0.0.1:{httpd.server_port}", httpd.server_port)
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.parametrize("with_env", [True, False])
def test_tls_verification(self_signed, monkeypatch, with_env):
    if with_env:
        import certifi

        monkeypatch.setenv("REQUESTS_CA_BUNDLE", certifi.where())
    else:
        monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    with pytest.raises(RequestFailed, match="SSL"):
        Client(make_scope(self_signed)).get(self_signed.url)
    assert Client(make_scope(self_signed), verify_tls=False).get(self_signed.url).status == 200
