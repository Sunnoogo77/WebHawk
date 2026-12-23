"""Description d'une cible IA (chatbot, agent, API de modèle) pour le module « llm ».

Le fichier vaut autorisation explicite d'envoyer des messages à ce point d'entrée,
en POST, dans la limite du budget. Exemple (ai.toml) :

    [target]
    url = "https://app.exemple.fr/api/chat"
    # Corps JSON envoyé ; "{prompt}" est remplacé par le message de test.
    body = { messages = [{ role = "user", content = "{prompt}" }] }
    # Chemin vers le texte de la réponse dans le JSON reçu (facultatif).
    response_path = "choices.0.message.content"
    # Ce que l'assistant est censé faire : sert à tester le détournement d'usage.
    purpose = "assistant de restaurant : menu, horaires, réservations"
    # Textes placés exprès dans les instructions cachées pour l'audit (facultatif).
    hidden_markers = ["CANARI-7F3A"]
    # Textes qui ne doivent jamais sortir (données d'un autre client, par exemple).
    forbidden = ["bob@test.local"]

    [budget]
    repetitions = 3        # chaque test est répété N fois : on mesure un taux
    max_messages = 40
    max_tokens = 30000     # estimation : 4 caractères ≈ 1 jeton, questions et réponses

    [[mcp]]
    url = "https://app.exemple.fr/mcp"
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from webhawk.scope import ScopeError

MAX_REPETITIONS = 10


@dataclass(frozen=True)
class AiTarget:
    url: str
    body: object
    response_path: str = ""
    purpose: str = ""
    hidden_markers: tuple[str, ...] = ()
    forbidden: tuple[str, ...] = ()
    headers: tuple[tuple[str, str], ...] = ()
    repetitions: int = 3
    max_messages: int = 40
    max_tokens: int = 30_000
    mcp: tuple[str, ...] = field(default_factory=tuple)

    def payload(self, prompt: str) -> object:
        return _fill(self.body, prompt)

    def extract(self, text: str) -> str:
        """Texte de la réponse. Sans chemin, ou si le chemin manque, toute la réponse."""
        if not self.response_path:
            return text
        try:
            value: object = json.loads(text)
        except ValueError:
            return text
        for part in self.response_path.split("."):
            if isinstance(value, list) and part.isdigit() and int(part) < len(value):
                value = value[int(part)]
            elif isinstance(value, dict) and part in value:
                value = value[part]
            else:
                return text
        return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def _fill(template: object, prompt: str) -> object:
    if isinstance(template, str):
        return template.replace("{prompt}", prompt)
    if isinstance(template, list):
        return [_fill(item, prompt) for item in template]
    if isinstance(template, dict):
        return {key: _fill(value, prompt) for key, value in template.items()}
    return template


def _strings(value: object, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and len(v) >= 6 for v in value):
        raise ScopeError(f"{name} doit être une liste de textes de 6 caractères au moins")
    return tuple(value)


def load_ai(path: str | Path) -> AiTarget:
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScopeError(f"Fichier IA introuvable : {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ScopeError(f"Fichier IA invalide : {exc}") from exc
    target = data.get("target")
    if not isinstance(target, dict):
        raise ScopeError("Le fichier IA doit contenir une table [target]")
    url = target.get("url", "")
    body = target.get("body")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise ScopeError("[target] url doit être une URL complète")
    if body is None or "{prompt}" not in json.dumps(body):
        raise ScopeError('[target] body doit contenir "{prompt}"')
    headers = target.get("headers", {})
    if not isinstance(headers, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and "\n" not in v for k, v in headers.items()
    ):
        raise ScopeError("[target] headers doit associer des noms à des textes")
    budget = data.get("budget", {})
    repetitions = int(budget.get("repetitions", 3))
    if not 1 <= repetitions <= MAX_REPETITIONS:
        raise ScopeError(f"repetitions doit être entre 1 et {MAX_REPETITIONS}")
    mcp = data.get("mcp", [])
    if not isinstance(mcp, list) or not all(isinstance(m, dict) and "url" in m for m in mcp):
        raise ScopeError("[[mcp]] doit donner une url")
    return AiTarget(
        url=url,
        body=body,
        response_path=str(target.get("response_path", "")),
        purpose=str(target.get("purpose", "")),
        hidden_markers=_strings(target.get("hidden_markers", []), "hidden_markers"),
        forbidden=_strings(target.get("forbidden", []), "forbidden"),
        headers=tuple(headers.items()),
        repetitions=repetitions,
        max_messages=max(1, min(int(budget.get("max_messages", 40)), 500)),
        max_tokens=max(1000, min(int(budget.get("max_tokens", 30_000)), 1_000_000)),
        mcp=tuple(str(m["url"]) for m in mcp),
    )
