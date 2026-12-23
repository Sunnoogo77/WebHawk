# WebHawk

![WebHawk](img/WebHawk_Interface.png)

WebHawk évalue la sécurité d'une application web, d'une API, d'un SaaS ou d'une appli IA, en ligne de commande et sans action destructive. Il détecte et prouve avec l'impact minimal : jamais d'exploitation, de suppression, de persistance ni d'exfiltration.

Il produit un rapport JSON, SARIF, HTML et PDF. Chaque constat donne sa preuve, sa correction, ses références (CWE, OWASP, MITRE ATT&CK ou ATLAS) et la commande pour re-tester après correction. Un humain ou un agent peut donc corriger puis relancer en boucle.

> **Audits autorisés uniquement.** Vous devez posséder la cible ou avoir l'accord écrit de son propriétaire. Vous êtes seul responsable de l'usage de l'outil. Lisez [DISCLAIMER.md](DISCLAIMER.md).

**État : version alpha.** 22 modules, mesurés sur Juice Shop, DVWA, WebGoat et un faux assistant IA : voir [docs/MESURES.md](docs/MESURES.md). Les limites connues y sont listées.

## Installation

Python 3.11 ou plus récent.

```sh
git clone https://github.com/Sunnoogo77/WebHawk.git
cd WebHawk
python3 -m venv .venv
. .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install .
```

## Premier audit

**1. Créer le fichier de périmètre**

```sh
webhawk init app.exemple.fr
```

Ouvrez `scope.toml`, indiquez la référence de l'autorisation et qui l'a donnée, puis acceptez la responsabilité. Sans ce fichier rempli, WebHawk refuse de démarrer.

**2. Voir ce qui serait envoyé, sans rien envoyer**

```sh
webhawk scan https://app.exemple.fr --all --active --dry-run
```

La simulation ne lit pas la page. Elle ne peut donc pas lister les tests qui dépendent de son contenu.

**3. Lancer l'audit**

```sh
webhawk scan https://app.exemple.fr --all            # mode passif
webhawk scan https://app.exemple.fr --all --active   # mode actif
```

Le rapport et le journal des requêtes sont écrits dans `reports/`.

## Modes

| Mode | Option | Ce qui est envoyé |
|---|---|---|
| Passif (par défaut) | aucune | Une lecture normale de la page de départ |
| Actif | `--active` | Explore le site (40 pages max, sans sortir du périmètre), puis envoie des valeurs de test inoffensives, en lecture |
| Actif avec formulaires | `--active --allow-forms` | Aussi des formulaires POST : **peut créer des données** |

## Modules

| Module | Mode | Rôle |
|---|---|---|
| `headers` | passif | En-têtes de sécurité HTTP |
| `csp` | passif | Faiblesses de la Content-Security-Policy |
| `cookies` | passif | Cookies sans Secure, HttpOnly ou SameSite |
| `csrf` | passif | Formulaires POST sans jeton visible |
| `idor` | passif | Identifiants à tester à la main |
| `ssrf` | passif | Paramètres recevant une URL, à vérifier à la main |
| `jwt` | passif | JWT non signés, sans expiration ou avec des données sensibles |
| `secrets` | passif | Clés et jetons visibles dans le code servi, source maps |
| `components` | passif | Bibliothèques et serveurs aux failles connues (CVE) |
| `cloud` | passif | Stockages S3, GCS, Azure, Firebase cités |
| `ports` | actif | Ports courants, si `port_scan = true` |
| `files` | actif | Fichiers sensibles exposés |
| `cors` | actif | Origines étrangères acceptées |
| `oauth` | actif | Configuration OAuth / OpenID Connect dépréciée |
| `tenant` | actif | Un compte lit les données d'un autre (avec `--auth`) |
| `api` | actif | Spécification OpenAPI et GraphQL ; leurs opérations GET sont testées |
| `xss` | actif | Balise inerte renvoyée sans échappement |
| `sqli` | actif | Erreur SQL provoquée par un guillemet |
| `lfi` | actif | Traversée de chemin |
| `rce` | actif | Commande prouvée par un calcul |
| `llm` | actif | Appli IA : injection, détournement d'usage, fuites (avec `--ai`) |
| `mcp` | actif | Serveurs MCP : accès, outils exposés, descriptions piégées (avec `--ai`) |

Pour un seul module : `--module headers`. L'option peut être répétée.

## Garde-fous

- Toute requête est vérifiée contre le périmètre, redirections comprises.
- Les chemins risqués (`logout`, `delete`...) sont évités par défaut.
- Aucun formulaire ni lien contenant un mot de passe n'est envoyé : cela pourrait changer ou verrouiller un compte.
- Les secrets trouvés sont masqués et jamais essayés.
- Seuls GET, HEAD et OPTIONS sont permis, plus POST avec `--allow-forms`.
- Débit et nombre total de requêtes sont limités.
- Le certificat TLS est vérifié, sauf avec `--ignore-ssl`.
- L'outil s'identifie par `WebHawk/<version>`.
- Les secrets reconnus sont masqués dans le rapport et le journal.
- Ctrl+C arrête proprement et conserve les résultats.
- Chaque faille est prouvée deux fois, avec une nouvelle valeur, avant d'être signalée.

Le masquage repose sur des formats connus : relisez un rapport avant de le partager.

## Lire le résultat

À chaque scan, `reports/` reçoit le même rapport en plusieurs formats :

| Fichier | Pour qui |
|---|---|
| `.json` | Un agent ou un script : constats, preuves, corrections, commande de re-test |
| `.sarif` | GitHub code scanning et les outils de CI |
| `.html` | Lecture dans un navigateur, sans connexion à Internet |
| `.pdf` | Envoi au client ou archivage (`pip install ".[pdf]"`) |
| `.requests.jsonl` | Journal de chaque requête envoyée |

Pour choisir : `--report json,html`.

Chaque module a un état : `completed`, `partial`, `not_tested`, `failed` ou `stopped`. **`not_tested` ne veut jamais dire « sain ».**

| Code de sortie | Sens |
|---|---|
| 0 | Scan terminé, avec ou sans constats |
| 1 | Scan incomplet |
| 2 | Erreur d'utilisation ou de périmètre |
| 130 | Arrêt demandé |

## Scan connecté

Créez un fichier `auth.toml` (jamais versionné) avec un ou deux comptes de test, puis ajoutez `--auth auth.toml`. Voir [docs/AUTH.md](docs/AUTH.md).

## Appli IA

Décrivez le chatbot ou l'agent dans `ai.toml`, puis ajoutez `--ai ai.toml`. Voir [docs/IA.md](docs/IA.md).

## Reprendre un scan interrompu

Après Ctrl+C ou un budget de requêtes épuisé, relancez la même commande avec `--resume` :

```sh
webhawk scan https://app.exemple.fr --all --active --resume reports/app.exemple.fr_20261222_101500.json
```

Les modules terminés ne sont pas relancés et leurs constats sont gardés. Le même rapport est complété. La reprise est refusée si la cible ou l'autorisation a changé.

## Mesures

Résultats réels sur des applis vulnérables locales : [docs/MESURES.md](docs/MESURES.md).

## Docker

```sh
docker build -t webhawk .
docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/work" webhawk scan https://app.exemple.fr --all
```

`scope.toml` doit se trouver dans le dossier courant. Les rapports y sont écrits aussi.

## Contribuer

- [CONTRIBUTING.md](CONTRIBUTING.md) : installer, tester, proposer une modification.
- [docs/MODULE.md](docs/MODULE.md) : écrire un module.
- [SECURITY.md](SECURITY.md) : signaler une faille de WebHawk lui-même.

## Licence

[MIT](LICENSE)
