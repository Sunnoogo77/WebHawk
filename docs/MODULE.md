# Écrire un module

Un module est une classe Python dans `webhawk/modules/`. Il reçoit un contexte, envoie ses
requêtes par `ctx.client` et produit des constats. Le reste (périmètre, budget, débit, journal,
masquage des secrets, rapports) est déjà géré.

## 1. Le module

Exemple complet : signaler un en-tête qui révèle la version du serveur.

```python
# webhawk/modules/banner.py
import re

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

VERSION = re.compile(r"\d+\.\d+")


class Banner(Module):
    name = "banner"                       # identifiant court, utilisé par --module
    summary = "Version du serveur révélée"
    active = False                        # True si le module envoie des valeurs de test

    def run(self, ctx):
        page = ctx.page()                 # page de départ, lue une seule fois pour tous
        server = page.headers.get("Server", "")
        if not server:
            raise NotApplicable("aucun en-tête Server")   # rapport : « non testé »
        if VERSION.search(server):
            yield self.finding(
                "version-disclosed",
                "Version du serveur révélée",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                url=page.url,
                evidence=f"Server: {server}",
                remediation="Masquer la version dans la configuration du serveur.",
                cwe="CWE-200",
                owasp="A02:2025 Security Misconfiguration",
            )
```

Puis ajoutez `Banner` à la liste `MODULES` de `webhawk/modules/__init__.py`. L'ordre compte :
les modules passifs d'abord.

## 2. Ce que le contexte fournit

| Appel | Rôle |
|---|---|
| `ctx.page()` | Page de départ |
| `ctx.pages()` | Page de départ et pages explorées (mode actif) |
| `ctx.scripts()` | Scripts JavaScript lus pendant l'exploration |
| `ctx.points()` | Paramètres testables (liens, formulaires, OpenAPI) |
| `ctx.attempt(fonction, ...)` | Requête dont l'échec est compté sans arrêter le module |
| `ctx.client.get(url, headers=..., account=...)` | Lecture contrôlée |
| `ctx.client.accounts` | Comptes de test (`--auth`) |
| `ctx.ai` | Cible IA (`--ai`) |

## 3. Les règles

- **Prouver, pas exploiter.** Un marqueur aléatoire et inerte suffit. Jamais de suppression,
  de modification, de lecture de données réelles ni de contournement.
- **Confirmer.** Un signal isolé peut être un hasard : refaites la preuve avec une nouvelle
  valeur avant de signaler (voir `xss.py`, `sqli.py`).
- **Comparer à une référence.** Demandez d'abord la réponse normale, puis la réponse au test.
- **« Non testé » n'est pas « sain ».** Levez `NotApplicable` quand il n'y a rien à tester.
- **Jamais de secret en clair** dans `evidence` : montrez le type et quelques caractères.
- **Aucune requête directe.** N'importez pas `requests` : passez toujours par `ctx.client`.

## 4. Les tests

Chaque module a un cas vulnérable et un cas sain, contre un serveur local :

```python
# tests/test_banner.py
from webhawk.modules.banner import Banner


def test_banner_vulnerable(serve, scan):
    server = serve(lambda r: (200, "text/html", "ok", {"Server": "nginx/1.18.0"}))
    (found,) = scan(server, Banner, active=False).findings
    assert found.rule == "version-disclosed"


def test_banner_healthy(serve, scan):
    server = serve(lambda r: (200, "text/html", "ok", {"Server": "nginx"}))
    assert scan(server, Banner, active=False).findings == []
```

`serve` démarre un serveur sur `127.0.0.1`. `scan` lance le module comme la ligne de commande.
Lancez `pytest` et `ruff check .` avant d'ouvrir la pull request.

## 5. Les références

- `cwe` : identifiant CWE de la faiblesse.
- `owasp` : catégorie OWASP Top 10:2025, API Security Top 10:2023 ou LLM Top 10:2026.
- MITRE ATT&CK ou ATLAS : ajoutez votre module dans `webhawk/mapping.py`.
