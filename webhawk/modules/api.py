import json
from urllib.parse import urlencode, urljoin

from webhawk.plugin import Confidence, Module, NotApplicable, Severity
from webhawk.surface import InjectionPoint

OWASP = "API9:2023 Improper Inventory Management"
SPEC_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs",
    "/api-docs/swagger.json",
    "/api/openapi.json",
    "/api/swagger.json",
    "/swagger/v1/swagger.json",
)
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/graphql/v1")
INTROSPECTION = "{__schema{queryType{name}types{name}}}"
MAX_POINTS = 60


def spec_points(spec: dict, base: str) -> list[InjectionPoint]:
    """Paramètres de requête des opérations GET d'une spécification OpenAPI ou Swagger.

    Seules les opérations GET sont retenues : les autres modifient des données.
    Les paramètres de chemin prennent leur exemple, sinon « 1 ».
    """
    servers = spec.get("servers") or []
    root = spec.get("basePath", "")
    if servers and isinstance(servers[0], dict):
        root = servers[0].get("url", "")
    points = []
    for path, operations in (spec.get("paths") or {}).items():
        if not isinstance(operations, dict) or not isinstance(operations.get("get"), dict):
            continue
        params = [*operations.get("parameters", []), *operations["get"].get("parameters", [])]
        concrete = path
        query = []
        for param in params:
            if not isinstance(param, dict) or "$ref" in param:
                continue
            example = str(param.get("example", param.get("schema", {}).get("example", "1")))
            if param.get("in") == "path":
                concrete = concrete.replace("{" + str(param.get("name")) + "}", example)
            elif param.get("in") == "query":
                query.append((str(param.get("name")), example))
        if "{" in concrete or not query:
            continue
        url = urljoin(urljoin(base, root.rstrip("/") + "/"), concrete.lstrip("/"))
        for name, _ in query:
            points.append(InjectionPoint("GET", url, tuple(query), name))
    return points[:MAX_POINTS]


class Api(Module):
    """Cherche une spécification OpenAPI et un point GraphQL, en lecture seule.

    Les opérations GET trouvées sont transmises aux modules d'injection suivants.
    """

    name = "api"
    summary = "Spécification OpenAPI et GraphQL exposés"
    active = True

    def run(self, ctx):
        base = urljoin(ctx.page().url, "/")
        found = False
        for path in SPEC_PATHS:
            url = urljoin(base, path)
            if not ctx.client.scope.allows_url(url):
                continue
            response = ctx.attempt(ctx.client.get, url)
            spec = _json(response)
            if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec):
                continue
            found = True
            points = spec_points(spec, url)
            ctx.add_points(points)
            count = len(spec.get("paths") or {})
            yield self.finding(
                "openapi-exposed",
                "Spécification d'API publique",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                url=url,
                evidence=f"{count} chemins décrits ; {len(points)} paramètres GET ajoutés "
                "aux tests",
                remediation="Vérifier que la publication est voulue ; sinon la réserver aux "
                "personnes connectées.",
                cwe="CWE-200",
                owasp=OWASP,
            )
            break
        for path in GRAPHQL_PATHS:
            url = urljoin(base, path)
            if not ctx.client.scope.allows_url(url):
                continue
            probe = ctx.attempt(ctx.client.get, f"{url}?{urlencode({'query': '{__typename}'})}")
            data = _json(probe)
            if not isinstance(data, dict) or "data" not in data and "errors" not in data:
                continue
            found = True
            schema = _json(
                ctx.attempt(ctx.client.get, f"{url}?{urlencode({'query': INTROSPECTION})}")
            )
            types = (((schema or {}).get("data") or {}).get("__schema") or {}).get("types")
            if isinstance(types, list):
                yield self.finding(
                    "graphql-introspection",
                    "Introspection GraphQL ouverte",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    url=url,
                    evidence=f"le schéma complet est lisible ({len(types)} types)",
                    remediation="Désactiver l'introspection en production ou la réserver aux "
                    "administrateurs.",
                    cwe="CWE-200",
                    owasp="API8:2023 Security Misconfiguration",
                )
            break
        if not found:
            raise NotApplicable("ni spécification OpenAPI ni GraphQL aux emplacements courants")


def _json(response):
    if response is None or response.status != 200:
        return None
    try:
        return json.loads(response.text)
    except ValueError:
        return None
