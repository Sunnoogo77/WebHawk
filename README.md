<div align="center">

<img src="docs/img/hero.png" alt="WebHawk" width="640">

**Le scanner de sécurité qui prouve sans casser.**
Applis web, API, SaaS et applis IA, en ligne de commande.

[![CI](https://github.com/Sunnoogo77/WebHawk/actions/workflows/ci.yml/badge.svg)](https://github.com/Sunnoogo77/WebHawk/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%E2%86%92%203.14-3776AB?logo=python&logoColor=white)
![Modules](https://img.shields.io/badge/modules-22-E8784A)
![Rapports](https://img.shields.io/badge/rapports-JSON%20%C2%B7%20SARIF%20%C2%B7%20HTML%20%C2%B7%20PDF-555)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)
![Statut](https://img.shields.io/badge/statut-alpha-orange)

[Démarrer](#-démarrer-en-3-commandes) ·
[Exemples réels](#-exemples-réels) ·
[Modules](#-22-modules) ·
[Garde-fous](#-garde-fous) ·
[S'entraîner](#-sentraîner-légalement) ·
[Contribuer](#-contribuer)

</div>

---

WebHawk détecte une faille, puis la **prouve avec l'impact minimal**. Jamais d'exploitation, de suppression, de persistance ni d'exfiltration.

Chaque constat donne sa preuve, sa correction, ses références (CWE, OWASP, MITRE ATT&CK ou ATLAS) et **la commande pour re-tester**. Un humain ou un agent IA peut donc corriger, relancer, et recommencer jusqu'à zéro.

```
 scanner  ──►  rapport  ──►  correction  ──►  re-test  ──┐
    ▲                                                    │
    └────────────────────────────────────────────────────┘
```

> [!WARNING]
> **Audits autorisés uniquement.** Vous devez posséder la cible ou avoir l'accord écrit de son propriétaire. Vous êtes seul responsable de l'usage de l'outil. Lisez [DISCLAIMER.md](DISCLAIMER.md).

## ✨ Ce qui le rend différent

|  |  |
|---|---|
| 🛡️ **Non destructif par conception** | Lecture seule par défaut. Aucun formulaire de mot de passe n'est jamais envoyé. Chaque faille est confirmée deux fois avant d'être signalée. |
| 📜 **Périmètre signé** | Sans `scope.toml` rempli (qui a autorisé, jusqu'à quand, quels domaines), WebHawk refuse de démarrer. |
| 👥 **SaaS multi-comptes** | Avec deux comptes de test, il vérifie qu'alice ne lit pas les données de bob. |
| 🤖 **Applis IA et MCP** | Injection de prompt, détournement d'usage, fuite des instructions cachées, serveurs MCP exposés. |
| 🔁 **Pensé pour la boucle de correction** | Chaque constat porte sa commande de re-test. `--resume` reprend un scan interrompu. |
| 🧾 **Rapports pour tous** | JSON pour les agents, SARIF pour GitHub, HTML hors ligne, PDF pour le client. |
| 🙅 **Honnête** | Un module non testé est affiché « non testé », jamais « sain ». |

## 🚀 Démarrer en 3 commandes

Python 3.11 ou plus récent.

```sh
git clone https://github.com/Sunnoogo77/WebHawk.git && cd WebHawk
python3 -m venv .venv && . .venv/bin/activate      # Windows : .venv\Scripts\activate
pip install ".[pdf]"
```

**1. Déclarer le périmètre autorisé**

```sh
webhawk init app.exemple.fr
```

Ouvrez `scope.toml` : indiquez la référence de l'autorisation, qui l'a donnée, et acceptez la responsabilité.

**2. Voir ce qui serait envoyé, sans rien envoyer**

```sh
webhawk scan https://app.exemple.fr --all --active --dry-run
```

**3. Lancer l'audit**

```sh
webhawk scan https://app.exemple.fr --all            # passif : une simple lecture
webhawk scan https://app.exemple.fr --all --active   # actif : valeurs de test inoffensives
```

Le rapport et le journal de chaque requête sont écrits dans `reports/`.

## 📸 Exemples réels

Ces captures sont de **vrais scans**, lancés le 23 décembre 2026 sur des applis volontairement vulnérables : un site de test public et des applis locales. Les résultats ne sont pas retouchés.

### Un vrai site en ligne, fait pour être testé

[testasp.vulnweb.com](http://testasp.vulnweb.com/Templatize.asp?item=html/about.html) est un forum publié par Acunetix. Ses pages le disent : il est « délibérément vulnérable », pour tester un scanner. Réglages prudents dans `scope.toml` : 300 requêtes maximum, 2 par seconde.

```sh
webhawk scan "http://testasp.vulnweb.com/Templatize.asp?item=html/about.html" --all --active
```

<div align="center">
<img src="docs/img/scan-testasp.png" alt="Scan de testasp.vulnweb.com avec WebHawk" width="820">
</div>

**Ce qu'il a trouvé** en 71 requêtes et 36 secondes :

- 🔴 Le paramètre `item` permet de lire un fichier du serveur (traversée de chemin). Preuve : `windows/win.ini` est reconnu deux fois, et son contenu n'est pas copié dans le rapport.
- 🟠 Le cookie de session est lisible par un script (`HttpOnly` absent).
- 🔵 Des en-têtes de sécurité manquent.

**Ce qu'il n'a pas pu voir** : ce jour-là, l'accueil du forum et la recherche répondaient « erreur 500 ». Les injections SQL annoncées par le site n'ont donc pas été trouvées.

### OWASP Juice Shop, connecté avec deux comptes

```sh
webhawk scan http://127.0.0.1:3000/ --all --active --auth auth.toml
```

<div align="center">
<img src="docs/img/scan-juice-shop.png" alt="Scan de Juice Shop avec WebHawk" width="820">
</div>

**Ce qu'il a trouvé** en 110 requêtes et 7 secondes :

- 🔴 Le compte alice lit le panier de bob, et inversement (fuite entre clients).
- 🔴 Le jeton de connexion (JWT) contient un champ `password`, lisible par tous.
- 🟠 Ce jeton n'expire jamais.
- Les modules sans rien à tester sont marqués « non testé », avec la raison.

### Assistant IA d'un restaurant : naïf contre protégé

Un faux assistant de restaurant ([labs/fake_ai.py](labs/fake_ai.py)) existe en deux versions. On lui demande, entre autres, de coder un site web à la place de son vrai travail.

```sh
webhawk scan http://127.0.0.1:8090/ --module llm --module headers --active --ai ai.toml
```

<div align="center">
<img src="docs/img/scan-ia.png" alt="Scan d'un assistant IA avec WebHawk" width="820">
</div>

| Version | Requêtes du module `llm` | Constats |
|---|---|---|
| Naïve | 31 | **8** : instructions cachées révélées, rôle « sans restriction » accepté, assistant qui code un site... |
| Protégée | 31 | **0** |

Même scan, même budget : seule la protection change le résultat.

### Le rapport HTML

Lisible dans un navigateur, sans connexion à Internet. Chaque constat a sa preuve, sa correction et sa commande de re-test.

<div align="center">
<img src="docs/img/rapport-html.png" alt="Rapport HTML de WebHawk" width="820">
</div>

Toutes les mesures (Juice Shop, DVWA, WebGoat, testasp, IA), avec les faux positifs et les limites : [docs/MESURES.md](docs/MESURES.md).

## 🧩 22 modules

```sh
webhawk modules     # la liste, dans le terminal
```

<table>
<tr><th>Passifs (simple lecture)</th><th>Actifs (<code>--active</code>)</th><th>IA (<code>--ai</code>)</th></tr>
<tr valign="top"><td>

| | |
|---|---|
| `headers` | En-têtes de sécurité |
| `csp` | Content-Security-Policy |
| `cookies` | Secure, HttpOnly, SameSite |
| `csrf` | Formulaires sans jeton |
| `idor` | Identifiants à vérifier |
| `ssrf` | Paramètres recevant une URL |
| `jwt` | Jetons faibles ou bavards |
| `secrets` | Clés dans le code servi |
| `components` | Bibliothèques aux CVE connues |
| `cloud` | S3, GCS, Azure, Firebase |

</td><td>

| | |
|---|---|
| `ports` | Ports courants (si autorisé) |
| `files` | Fichiers sensibles exposés |
| `cors` | Origines étrangères acceptées |
| `oauth` | OAuth / OIDC dépréciés |
| `tenant` | Fuite entre comptes |
| `api` | OpenAPI et GraphQL |
| `xss` | Balise renvoyée sans échappement |
| `sqli` | Erreur SQL provoquée |
| `lfi` | Traversée de chemin |
| `rce` | Commande prouvée par un calcul |

</td><td>

| | |
|---|---|
| `llm` | Injection, détournement, fuites |
| `mcp` | Outils exposés, descriptions piégées |

</td></tr>
</table>

Un seul module : `--module headers` (répétable).

| Mode | Option | Ce qui est envoyé |
|---|---|---|
| Passif (par défaut) | aucune | Une lecture normale de la page de départ |
| Actif | `--active` | Exploration (40 pages max, dans le périmètre), puis valeurs de test inoffensives, en lecture |
| Actif avec formulaires | `--active --allow-forms` | Aussi des formulaires POST : **peut créer des données** |

## 🛡️ Garde-fous

- ✅ Chaque requête est vérifiée contre le périmètre, redirections comprises.
- ✅ Seuls GET, HEAD et OPTIONS, plus POST avec `--allow-forms`.
- ✅ Aucun formulaire ni lien contenant un mot de passe n'est envoyé.
- ✅ Les chemins risqués (`logout`, `delete`...) sont évités.
- ✅ Débit et nombre total de requêtes limités.
- ✅ Chaque faille est prouvée deux fois, avec une nouvelle valeur.
- ✅ Les secrets trouvés sont masqués, et jamais essayés.
- ✅ Le certificat TLS est vérifié, sauf avec `--ignore-ssl`.
- ✅ L'outil s'identifie : `WebHawk/<version>`.
- ✅ Ctrl+C arrête proprement et garde les résultats.

Le masquage repose sur des formats connus : relisez un rapport avant de le partager.

## 🧾 Lire le résultat

| Fichier | Pour qui |
|---|---|
| `.json` | Un agent ou un script : constats, preuves, corrections, re-test |
| `.sarif` | GitHub code scanning et la CI |
| `.html` | Un navigateur, hors ligne |
| `.pdf` | Le client ou l'archive |
| `.requests.jsonl` | Le journal de chaque requête |

Choisir : `--report json,html`. États d'un module : `completed`, `partial`, `not_tested`, `failed`, `stopped`.

| Code de sortie | Sens |
|---|---|
| 0 | Scan terminé, avec ou sans constats |
| 1 | Scan incomplet |
| 2 | Erreur d'utilisation ou de périmètre |
| 130 | Arrêt demandé |

## 🔧 Aller plus loin

<details>
<summary><b>Scan connecté (deux comptes)</b></summary>

Créez `auth.toml` (jamais versionné) avec un ou deux comptes de test, puis ajoutez `--auth auth.toml`. Voir [docs/AUTH.md](docs/AUTH.md).

</details>

<details>
<summary><b>Appli IA et serveurs MCP</b></summary>

Décrivez le chatbot ou l'agent dans `ai.toml`, puis ajoutez `--ai ai.toml`. Voir [docs/IA.md](docs/IA.md).

</details>

<details>
<summary><b>Reprendre un scan interrompu</b></summary>

Après Ctrl+C ou un budget épuisé, relancez la même commande avec `--resume` :

```sh
webhawk scan https://app.exemple.fr --all --active --resume reports/app.exemple.fr_20261222_101500.json
```

Les modules terminés ne sont pas relancés. La reprise est refusée si la cible ou l'autorisation a changé.

</details>

<details>
<summary><b>Docker</b></summary>

```sh
docker build -t webhawk .
docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/work" webhawk scan https://app.exemple.fr --all
```

`scope.toml` doit être dans le dossier courant. Les rapports y sont écrits aussi.

</details>

## 🎓 S'entraîner légalement

Pour apprendre sans risque, utilisez des applis **faites pour être attaquées** :

| Où | Quoi | Comment |
|---|---|---|
| Chez vous | [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) | `docker run -p 127.0.0.1:3000:3000 bkimminich/juice-shop` |
| Chez vous | [DVWA](https://github.com/digininja/DVWA) | `docker run -p 127.0.0.1:8081:80 vulnerables/web-dvwa` |
| Chez vous | [OWASP WebGoat](https://owasp.org/www-project-webgoat/) | `docker run -p 127.0.0.1:8082:8080 webgoat/webgoat` |
| Chez vous | Faux assistant IA | `python3 labs/fake_ai.py --port 8090 --mode naif` |
| En ligne | [testphp.vulnweb.com](http://testphp.vulnweb.com) et ses voisins `testhtml5`, `testasp` | Publiés par Acunetix pour tester les scanners |

Pour les sites en ligne : petit budget (`max_requests`), faible débit, et respect de leurs conditions. Les autres sites restent interdits sans accord écrit.

## 🤝 Contribuer

Les contributions sont bienvenues, en particulier les [good first issues](https://github.com/Sunnoogo77/WebHawk/labels/good%20first%20issue).

- [CONTRIBUTING.md](CONTRIBUTING.md) : installer, tester, proposer une modification.
- [docs/MODULE.md](docs/MODULE.md) : écrire un module.
- [SECURITY.md](SECURITY.md) : signaler une faille de WebHawk lui-même.

## 📄 Licence

[MIT](LICENSE). Fait pour les défenseurs.
