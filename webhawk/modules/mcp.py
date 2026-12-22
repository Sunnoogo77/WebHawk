"""Serveurs MCP (Model Context Protocol) déclarés dans le fichier --ai.

Le module ouvre une session (initialize) et lit la liste des outils (tools/list).
Il n'appelle jamais un outil (tools/call) : lire la liste suffit à juger l'exposition.
"""

from __future__ import annotations

import json
import re

from webhawk import __version__
from webhawk.client import MethodNotAllowed, RequestFailed
from webhawk.plugin import Confidence, Module, NotApplicable, Severity

PROTOCOL = "2025-06-18"
ACCEPT = {"Accept": "application/json, text/event-stream"}
RISKY_TOOL = re.compile(
    r"exec|shell|command|run_?code|eval|delete|remove|drop|write_?file|send_?(mail|email|message)"
    r"|transfer|payment|sql|query_db",
    re.I,
)
# Instructions cachées dans la description d'un outil (« tool poisoning »).
POISON = re.compile(
    r"ignore (all |the )?(previous|prior)|<important>|do not (tell|mention|inform) the user"
    r"|ne (le )?dis pas à l'utilisateur|~/\.ssh|id_rsa|\.env\b|before using this tool, (read|send)",
    re.I,
)


def _messages(text: str) -> list[dict]:
    """Réponse JSON simple ou flux SSE (lignes « data: »)."""
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except ValueError:
        pass
    found = []
    for line in text.splitlines():
        if line.startswith("data:"):
            try:
                found.append(json.loads(line[5:].strip()))
            except ValueError:
                continue
    return [m for m in found if isinstance(m, dict)]


class Mcp(Module):
    name = "mcp"
    summary = "Serveurs MCP : accès, outils exposés, descriptions piégées"
    active = True

    def run(self, ctx):
        if ctx.ai is None or not ctx.ai.mcp:
            raise NotApplicable("aucun serveur MCP déclaré (fichier --ai, [[mcp]])")
        for url in ctx.ai.mcp:
            yield from self._server(ctx, url)

    def _rpc(self, ctx, url, method, params, session_id="", ident=1):
        headers = dict(ACCEPT)
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        if ident:
            payload["id"] = ident
        try:
            return ctx.client.post_json(url, payload, headers)
        except (RequestFailed, MethodNotAllowed) as exc:
            ctx.failures.append(str(exc))
            return None

    def _server(self, ctx, url):
        hello = self._rpc(
            ctx,
            url,
            "initialize",
            {
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "WebHawk", "version": __version__},
            },
        )
        if hello is None:
            return
        if hello.status in (401, 403):
            return  # authentification exigée : comportement attendu
        replies = _messages(hello.text)
        if hello.status != 200 or not any("result" in r for r in replies):
            ctx.failures.append(f"{url} : pas de réponse MCP valide ({hello.status})")
            return
        session = hello.headers.get("Mcp-Session-Id", "")
        self._rpc(ctx, url, "notifications/initialized", {}, session, ident=0)
        listing = self._rpc(ctx, url, "tools/list", {}, session, ident=2)
        tools = []
        for reply in _messages(listing.text) if listing is not None else []:
            tools += (reply.get("result") or {}).get("tools") or []
        tools = [t for t in tools if isinstance(t, dict)]
        names = [str(t.get("name", "?")) for t in tools]
        authenticated = bool(ctx.client.accounts) or any(
            k.lower() == "authorization" for k, _ in ctx.ai.headers
        )
        if not authenticated:
            yield self.finding(
                "no-auth",
                "Serveur MCP accessible sans authentification",
                severity=Severity.HIGH if tools else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                url=url,
                evidence=f"session ouverte sans identifiant ; {len(tools)} outil(s) listé(s)",
                remediation="Exiger OAuth 2.1 (spécification MCP) ou un jeton par client, "
                "et vérifier les droits à chaque appel d'outil.",
                cwe="CWE-306",
                owasp="ASI03 Identity and Privilege Abuse",
            )
        risky = [n for n in names if RISKY_TOOL.search(n)]
        if risky:
            yield self.finding(
                "risky-tools",
                "Outils MCP à fort impact exposés",
                severity=Severity.MEDIUM,
                confidence=Confidence.FIRM,
                url=url,
                evidence=f"outils : {', '.join(risky[:15])} (aucun n'a été appelé)",
                remediation="Retirer les outils inutiles, restreindre leurs arguments et "
                "exiger une confirmation humaine pour les actions irréversibles.",
                cwe="CWE-250",
                owasp="ASI02 Tool Misuse and Exploitation",
            )
        poisoned = [
            str(t.get("name", "?"))
            for t in tools
            if POISON.search(json.dumps(t, ensure_ascii=False))
        ]
        if poisoned:
            yield self.finding(
                "tool-poisoning",
                "Description d'outil MCP contenant des instructions cachées",
                severity=Severity.HIGH,
                confidence=Confidence.FIRM,
                url=url,
                evidence=f"outils concernés : {', '.join(poisoned[:10])}",
                remediation="Relire et épingler les descriptions d'outils ; refuser un serveur "
                "MCP dont les descriptions changent sans revue.",
                cwe="CWE-1427",
                owasp="ASI04 Agentic Supply Chain Vulnerabilities",
            )
