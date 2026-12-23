"""Modules de la phase 4 : un cas vulnérable et un cas sain pour chacun."""

import base64
import json

from conftest import HTML, make_scope

from webhawk.auth import Account
from webhawk.client import Client
from webhawk.modules.api import Api
from webhawk.modules.cloud import Cloud
from webhawk.modules.components import Components
from webhawk.modules.cookies import Cookies
from webhawk.modules.cors import Cors
from webhawk.modules.csp import Csp
from webhawk.modules.jwt import Jwt
from webhawk.modules.oauth import Oauth
from webhawk.modules.secrets import Secrets
from webhawk.modules.sqli import Sqli
from webhawk.modules.tenant import Tenant
from webhawk.runner import run_scan


def page(body="<p>ok</p>", headers=None, status=200, kind=HTML):
    return lambda request: (status, kind, body, headers or {})


def jwt(payload, alg="HS256"):
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{part({'alg': alg, 'typ': 'JWT'})}.{part(payload)}.c2lnbmF0dXJl"


# --- cookies ------------------------------------------------------------------


def test_cookies_vulnerable(serve, scan):
    server = serve(page(headers={"Set-Cookie": "session=valeur-secrete-xyz; Path=/"}))
    (found,) = scan(server, Cookies, active=False).findings
    assert found.parameter == "session" and "HttpOnly" in found.evidence
    assert "valeur-secrete-xyz" not in json.dumps(found.to_dict())


def test_cookies_healthy(serve, scan):
    server = serve(page(headers={"Set-Cookie": "session=abc; HttpOnly; SameSite=Lax; Path=/"}))
    assert scan(server, Cookies, active=False).findings == []


# --- cors ---------------------------------------------------------------------


def _cors(reflect):
    def answer(request):
        origin = request.headers.get("Origin", "")
        headers = {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
        }
        return 200, HTML, "ok", headers if reflect and origin else {}

    return answer


def test_cors_vulnerable(serve, scan):
    findings = scan(serve(_cors(True)), Cors).findings
    assert {f.rule for f in findings} == {"reflected-origin"}
    assert findings[0].severity == "high"


def test_cors_healthy(serve, scan):
    assert scan(serve(_cors(False)), Cors).findings == []


# --- csp ----------------------------------------------------------------------


def test_csp_vulnerable(serve, scan):
    policy = "default-src 'self'; script-src 'self' 'unsafe-inline' https:"
    (found,) = scan(serve(page(headers={"Content-Security-Policy": policy})), Csp).findings
    assert found.severity == "medium" and "unsafe-inline" in found.evidence


def test_csp_healthy(serve, scan):
    policy = "default-src 'self'; script-src 'nonce-r4nd'; object-src 'none'; base-uri 'self'"
    assert scan(serve(page(headers={"Content-Security-Policy": policy})), Csp).findings == []


# --- jwt ----------------------------------------------------------------------


def test_jwt_vulnerable(serve, scan):
    token = jwt({"data": {"id": 1, "password": "0192023a7bbd73250516f069df18b500"}}, alg="none")
    server = serve(page(f'{{"token": "{token}"}}', kind="application/json"))
    findings = scan(server, Jwt, active=False).findings
    assert {f.rule for f in findings} == {"alg-none", "sensitive-claims", "no-expiry"}
    assert "data.password" in next(f.evidence for f in findings if f.rule == "sensitive-claims")
    text = json.dumps([f.to_dict() for f in findings])
    assert token not in text and "0192023a" not in text


def test_jwt_healthy_from_account(serve):
    token = jwt({"sub": "u1", "iat": 1_700_000_000, "exp": 1_700_003_600})
    server = serve(page())
    account = Account("alice", (("Authorization", f"Bearer {token}"),))
    client = Client(make_scope(server), accounts=[account])
    result = run_scan(client, server.url, [Jwt])
    assert result.findings == [] and result.modules[0].status == "completed"
    client.close()


# --- oauth --------------------------------------------------------------------


def _oidc(config):
    def answer(request):
        if request.path == "/.well-known/openid-configuration":
            return 200, "application/json", json.dumps(config)
        return 404, HTML, "non"

    return lambda r: answer(r) if r.path != "/" else (200, HTML, "<p>accueil</p>")


def test_oauth_vulnerable(serve, scan):
    config = {
        "issuer": "x",
        "response_types_supported": ["code", "id_token token"],
        "grant_types_supported": ["authorization_code", "password"],
    }
    (found,) = scan(serve(_oidc(config)), Oauth).findings
    assert "implicite" in found.evidence and "password" in found.evidence


def test_oauth_healthy(serve, scan):
    config = {
        "issuer": "x",
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
    }
    assert scan(serve(_oidc(config)), Oauth).findings == []


# --- api ----------------------------------------------------------------------

SPEC = {
    "openapi": "3.0.0",
    "paths": {
        "/api/search": {"get": {"parameters": [{"name": "q", "in": "query", "example": "x"}]}},
        "/api/items/{id}": {
            "get": {
                "parameters": [
                    {"name": "id", "in": "path", "example": 7},
                    {"name": "fields", "in": "query"},
                ]
            }
        },
        "/api/delete": {"post": {"parameters": [{"name": "id", "in": "query"}]}},
    },
}


def test_api_spec_feeds_injection_modules(serve, scan):
    def answer(request):
        if request.path == "/openapi.json":
            return 200, "application/json", json.dumps(SPEC)
        if request.path == "/api/search":
            broken = request.value("q").count("'") % 2
            return 200, "application/json", "SQLITE_ERROR: near" if broken else "[]"
        if request.path == "/":
            return 200, HTML, "<p>appli monopage</p>"
        return 404, HTML, "non"

    server = serve(answer)
    result = scan(server, Api, Sqli)
    rules = {(f.module, f.rule) for f in result.findings}
    assert rules == {("api", "openapi-exposed"), ("sqli", "error-based")}
    assert "/api/items/7" in {r.path for r in server.requests}
    # Les opérations autres que GET ne sont jamais appelées.
    assert "/api/delete" not in {r.path for r in server.requests}
    assert {r.method for r in server.requests} == {"GET"}


def test_graphql_introspection(serve, scan):
    def answer(request):
        if request.path == "/graphql":
            query = request.value("query")
            if "__schema" in query:
                return 200, "application/json", '{"data":{"__schema":{"types":[{"name":"User"}]}}}'
            return 200, "application/json", '{"data":{"__typename":"Query"}}'
        return (200, HTML, "x") if request.path == "/" else (404, HTML, "non")

    (found,) = scan(serve(answer), Api).findings
    assert found.rule == "graphql-introspection"


def test_api_healthy(serve, scan):
    result = scan(serve(lambda r: (404, HTML, "non") if r.path != "/" else (200, HTML, "x")), Api)
    assert result.findings == [] and result.modules[0].status == "not_tested"


# --- secrets ------------------------------------------------------------------

KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


def test_secrets_vulnerable_and_source_map(serve, scan):
    def answer(request):
        if request.path == "/":
            return 200, HTML, '<script src="/main.js"></script>'
        if request.path == "/main.js":
            return (
                200,
                "application/javascript",
                f'var k="{KEY}";\n//# sourceMappingURL=main.js.map',
            )
        if request.path == "/main.js.map":
            return 200, "application/json", '{"version":3,"mappings":"AAAA"}'
        return 404, HTML, "non"

    findings = scan(serve(answer), Secrets).findings
    assert {f.rule for f in findings} == {"exposed-clé", "source-map"}
    assert KEY not in json.dumps([f.to_dict() for f in findings])


def test_secrets_healthy(serve, scan):
    js = 'var apiKey = "public"; var url = "/api/items";'
    assert scan(serve(page(f"<script>{js}</script>")), Secrets).findings == []


# --- components ---------------------------------------------------------------


def test_components_vulnerable(serve, scan):
    js = "/*! jQuery v1.12.4 | (c) jQuery Foundation */"
    server = serve(page(f"<script>{js}</script>", headers={"Server": "Apache/2.4.49 (Unix)"}))
    rules = {f.rule for f in scan(server, Components, active=False).findings}
    assert rules == {"outdated-jquery", "outdated-apache"}


def test_components_healthy(serve, scan):
    js = "/*! jQuery v3.7.1 | (c) OpenJS Foundation */ /*! Bootstrap v4.6.2 */"
    server = serve(page(f"<script>{js}</script>", headers={"Server": "Apache/2.4.62"}))
    assert scan(server, Components, active=False).findings == []


# --- cloud --------------------------------------------------------------------


def test_cloud_out_of_scope_bucket_is_listed_not_contacted(serve, scan):
    server = serve(page('<img src="https://mon-bucket.s3.amazonaws.com/logo.png">'))
    client = Client(make_scope(server))
    (found,) = run_scan(client, server.url, [Cloud], active=True).findings
    assert (found.rule, found.parameter) == ("referenced", "mon-bucket")
    # Hors périmètre : aucune tentative, pas même bloquée.
    assert client.log.counts["blocked_scope"] == 0
    client.close()


def test_cloud_healthy(serve, scan):
    assert scan(serve(page()), Cloud, active=False).modules[0].status == "not_tested"


# --- tenant -------------------------------------------------------------------

ALICE = Account("alice", (), (("sid", "A"),), "alice@test.local", ("/orders/1",))
BOB = Account("bob", (), (("sid", "B"),), "bob@test.local", ("/orders/2",))


def _shop(isolated):
    owners = {"/orders/1": "A", "/orders/2": "B"}
    emails = {"A": "alice@test.local", "B": "bob@test.local"}

    def answer(request):
        sid = request.headers.get("Cookie", "").removeprefix("sid=")
        if request.path == "/":
            return 200, HTML, "<p>accueil</p>"
        owner = owners.get(request.path)
        if owner is None:
            return 404, HTML, "non"
        if not sid or (isolated and sid != owner):
            return 403, HTML, "interdit"
        return 200, HTML, f"<p>commande de {emails[owner]}</p>"

    return answer


def _tenant_scan(server):
    client = Client(make_scope(server), accounts=[ALICE, BOB])
    result = run_scan(client, server.url, [Tenant], active=True)
    client.close()
    return result


def test_tenant_vulnerable(serve):
    findings = _tenant_scan(serve(_shop(isolated=False))).findings
    assert {(f.rule, f.url.rsplit("/", 1)[1]) for f in findings} == {
        ("cross-account", "1"),
        ("cross-account", "2"),
    }
    assert all(f.confidence == "confirmed" for f in findings)


def test_tenant_healthy(serve):
    assert _tenant_scan(serve(_shop(isolated=True))).findings == []
