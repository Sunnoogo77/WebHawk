# Audit de WebHawk (phase 1)

- **Date** : 22 décembre 2026
- **Code audité** : `main` (`856b67f`) et `copilot/full-audit-and-fix` (`0bef4b4`, PR #1). Identifiants mis à jour après le retrait des anciens rapports de l'historique. Le code audité n'a pas changé.
- **Périmètre de cette phase** : lecture et mesure. Aucun fichier existant n'est modifié ; seul ce document est ajouté.

## 1. Synthèse

WebHawk n'est pas encore utilisable pour dire à un client si son SaaS est sécurisé. Trois raisons :

1. **Il peut faire des dégâts et sortir de sa cible.** Il envoie des payloads destructifs (`DROP TABLE`, `flushall`), soumet les formulaires en POST sans demander, et attaque les sites tiers liés depuis la page.
2. **Ses résultats ne sont pas fiables, dans les deux sens.** Une application saine peut recevoir 528 signalements de fichiers sensibles ; une vraie XSS dans un formulaire protégé par jeton n'est pas vue.
3. **Il échoue en silence.** Un simple lien relatif contenant `id` suffit à arrêter `--full` au milieu, avec un rapport vide et un code de sortie 0.

Décision proposée : **ne pas fusionner la branche Copilot**. Elle corrige de vrais bugs, mais conserve les payloads destructifs et multiplie le trafic par 2,5. On en reprend des morceaux choisis (section 5).

| Gravité | Nombre | Sens |
|---|---|---|
| Critique | 5 | Dommage possible chez la cible, ou attaque hors périmètre |
| Haute | 12 | Résultat faux ou perdu : le rapport trompe son lecteur |
| Moyenne | 11 | Couverture, robustesse ou confidentialité dégradée |
| Basse | 6 | Dette technique, documentation |

## 2. Méthode

Tout le code Python des deux branches a été lu, puis exécuté contre de petits serveurs HTTP écrits pour l'occasion sur `127.0.0.1`. Lors des essais par module, les connexions vers toute autre adresse étaient bloquées ; les essais en ligne de commande visaient uniquement `localhost`. Aucun site externe n'a été scanné.

Chaque constat porte une étiquette :

- **[testé]** : comportement reproduit par exécution ;
- **[lu]** : établi par lecture du code, sans exécution dédiée.

Limites : Juice Shop, DVWA et WebGoat n'ont pas été utilisés dans cette phase. Les cas testés sont des pages minimales : ils prouvent l'existence d'un défaut, pas sa fréquence sur de vrais sites. Le Dockerfile complet n'a pas été construit ; ses défauts ont été reproduits avec la même image de base et les mêmes paquets Python.

## 3. Vérification des points déjà repérés

| Point signalé | Verdict | Précision |
|---|---|---|
| SQLi : payloads destructifs | Confirmé | `DROP TABLE` et `xp_cmdshell`, `module/sql_scanner.py:14` |
| SQLi : fautes `SLEPP`, `SELCT` | Confirmé | `:11`, `:12`, `:13` |
| SQLi : virgule manquante | Confirmé | Fin de `:12` : deux payloads fusionnés, 18 au lieu de 19 |
| SSRF : `flushall` via gopher | Confirmé | `module/ssrf_scanner.py:29` |
| SSRF : faux positif si `127.0.0.1` est réaffiché | Confirmé [testé] | `:96`, même lorsque la valeur est correctement échappée |
| LFI : casse des signatures | Confirmé [testé] | `module/lfi_scanner.py:56-58` : 10 signatures sur 25 ne peuvent jamais correspondre |
| LFI : virgule manquante | Confirmé, effet nul aujourd'hui | `:33` : les deux chaînes fusionnées contiennent des majuscules, donc étaient déjà inactives |
| LFI : signatures trop larges | Confirmé [testé] | `:28`, `:36` : une page saine contenant « on line » donne 28 signalements sur 28 requêtes |
| CSRF : Referer/Origin cherchés dans la réponse | Confirmé [testé] | `module/csrf_scanner.py:43-51` : une page vide est déclarée vulnérable |
| IDOR : ID cherché dans `target` | Confirmé [testé] | `module/idor_scanner.py:203` ; peut aussi capturer le **numéro de port** de la cible |
| IDOR : condition inversée sur les cookies | Confirmé [testé] | `:190` : un cookie `user_id=42` affiche « aucun ID » et n'entre pas au rapport |
| IDOR : un 200 ne prouve rien | Confirmé [testé] | `:214` |
| `except: pass` masque les erreurs | Confirmé [testé] | `main.py:165-167` et les 10 blocs suivants |
| `--ignore-ssl` sans effet | Confirmé [testé] | `main.py:106`, jamais lu ensuite. Le TLS n'est pas vérifié dans LFI, SQLi, XSS, SSRF, RCE, répertoires ; il l'est dans en-têtes, IDOR et CSRF |
| Docker : colorama et lxml absents | Confirmé [testé] | `Dockerfile:5` : `ModuleNotFoundError: colorama`, puis lxml introuvable |
| `requirements.txt` manquant | Confirmé | Pourtant demandé par `README.md:151` |

## 4. Constats sur `main`

### Critique

| ID | Fichier:ligne | Constat | Correction |
|---|---|---|---|
| C1 | `module/sql_scanner.py:14` | `DROP TABLE users` et `xp_cmdshell` envoyés à la cible. [lu] | Supprimer. Test automatique qui interdit leur retour. |
| C2 | `module/ssrf_scanner.py:29` | Payload gopher qui viderait un Redis interne si la SSRF existe. [lu] | Supprimer. Preuve par un serveur témoin contrôlé par l'auditeur. |
| C3 | `sql_scanner.py:91`, `xss_scanner.py:233`, `ssrf_scanner.py:94`, `rce_scanner.py:95` | Formulaires POST soumis sans consentement. Pour une page avec un lien et un formulaire de 3 champs : 216 POST. Risque de créer des comptes, envoyer des e-mails, modifier des données. [testé] | GET seul par défaut ; POST derrière une option dédiée. |
| C4 | `xss_scanner.py:168`, `ssrf_scanner.py:52`, `rce_scanner.py:54` et recherche de formulaires | Aucun contrôle de périmètre : les liens et formulaires pointant vers un autre site sont attaqués. 57 requêtes d'attaque, dont 5 POST, reçues par un second serveur jamais désigné comme cible. Les redirections sortantes sont suivies aussi (19 sur 19 en SQLi). [testé] | Contrôle unique dans le client HTTP, répété à chaque redirection. |
| C5 | `module/xss_scanner.py:13` | Payload redirigeant vers `attacker.com`, un domaine tiers. S'il est stocké par la cible, ses vrais utilisateurs sont redirigés. [lu] | Marqueur unique inoffensif, sans script ni domaine externe. |

### Haute

| ID | Fichier:ligne | Constat | Correction |
|---|---|---|---|
| H1 | `main.py:130-167`, `idor_scanner.py:212` | `--full` s'arrête en silence dès qu'un module échoue. Avec un lien relatif `/item?id=5`, l'IDOR lève `MissingSchema` : XSS, CSRF, SSRF, RCE et répertoires ne sont jamais lancés, le rapport contient `"results": {}`, code de sortie 0. [testé] | Isoler chaque module, écrire au fil de l'eau, inscrire les erreurs au rapport, code de sortie non nul. |
| H2 | tous les modules | Aucun crawler : seule la page de départ est lue. Une application rendue en JavaScript n'expose ni lien ni formulaire, donc WebHawk affiche « Aucun SQLi détecté » sans avoir rien testé. [lu] | Crawler borné au périmètre. Le rapport distingue « testé et sain » de « non testé ». |
| H3 | `dir_scanner.py:39` | Tout code 200 vaut découverte. Sur une SPA qui répond 200 partout : 528 signalements sur 528 chemins. [testé] | Comparer à une page inexistante de référence et valider le contenu. |
| H4 | `rce_scanner.py:99` | « RCE » déclarée si la page réaffiche `echo RCE_TEST`, ou contient `uid=` dans un lien. [testé] | Faire calculer une valeur absente de la requête. |
| H5 | `rce_scanner.py:102` | Une page saine répondant en 4,3 s est signalée. [testé] | Mesure de référence et répétitions ; jamais une seule mesure. |
| H6 | `lfi_scanner.py:25-37` | Signatures trop larges et comparaison de casse erronée. Une vraie erreur `Warning: include(` n'est pas vue. [testé] | Motifs structurés, comparaison à la réponse de référence. |
| H7 | `sql_scanner.py:17-33`, `:57` | Pas de référence : une page de documentation citant « Fatal error » donne 18 signalements sur 19 requêtes. [testé] | Signaler seulement une différence reproductible. |
| H8 | `csrf_scanner.py:31`, `:43-51` | Toujours vulnérable, et le jeton Django `csrfmiddlewaretoken` n'est pas reconnu. `SameSite` est ignoré. [testé] | Examiner les formulaires modifiants, les jetons et `SameSite`. |
| H9 | `idor_scanner.py:80-229` | Jamais authentifié, sous-chaîne `id` présente dans « video », lien relatif non résolu. Ne peut pas prouver un IDOR. [testé] | Remplacer par un test à deux comptes (phase 4). |
| H10 | `xss_scanner.py:228`, `ssrf_scanner.py:89`, `rce_scanner.py:89` | Le paramètre est ajouté en double (`?q=a&q=payload`) au lieu d'être remplacé. Une vraie XSS est manquée si le serveur lit la première valeur. [testé] | Reconstruire la requête en remplaçant la valeur. |
| H11 | `xss_scanner.py:195`, `:233`, `sql_scanner.py:85` | Un seul champ envoyé, sans jeton ni autres champs ; `textarea` et `select` ignorés. Deux vraies XSS sur deux manquées. [testé] | Remplir tout le formulaire avec ses valeurs d'origine. |
| H12 | `sql_scanner.py:76` | URL d'action construite par concaténation : `/app` + `/login` donne `/app/login` au lieu de `/login`. [testé] | `urljoin`, puis contrôle de périmètre. |

### Moyenne

| ID | Fichier:ligne | Constat | Correction |
|---|---|---|---|
| M1 | `core/utils.py:48-57` | Pour une IP, le port, le chemin et le schéma sont perdus : `http://127.0.0.1:8000/app` devient `https://127.0.0.1`. Gênant pour les laboratoires locaux. [testé] | Conserver l'URL d'origine. |
| M2 | `main.py:131`, `port_scanner.py:35` | Le scan de ports reçoit `domaine:port`, échoue à le résoudre et conclut « aucun port ouvert ». [testé] | Passer le nom d'hôte seul. |
| M3 | tous les modules | Ni limite de débit, ni budget, ni arrêt propre. 867 requêtes pour une page avec un lien et un formulaire. [testé] | Débit et budget dans le client commun. |
| M4 | `lfi_scanner.py:60` | Affiche 500 caractères du fichier lu chez la cible. C'est déjà de l'exfiltration. [testé] | Preuve minimale et masquée. |
| M5 | `rce_scanner.py:17-27` | Exécute `cat /etc/passwd`, `ls -la`, `whoami` : plus que nécessaire pour prouver. [lu] | Calcul arithmétique inoffensif uniquement. |
| M6 | `ssrf_scanner.py:99-101` | Toute redirection 301/302, même vers `/login`, est rapportée et arrête les tests du paramètre. [testé] | Analyser la destination ; traiter la redirection ouverte à part. |
| M7 | `xss_scanner.py:235` | Reflet dans du JSON signalé comme XSS. [testé] | Tenir compte du type de contenu et du contexte HTML. |
| M8 | `headers_scanner.py:6-35` | Comparaison à une chaîne exacte : une configuration solide reçoit 5 « mal configuré ». Recommande `X-XSS-Protection: 1; mode=block`, alors que l'OWASP conseille de ne pas l'envoyer ou de mettre `0`. [testé] | Analyser les directives ; retirer cette recommandation. |
| M9 | `reports/`, `.gitignore` | 11 rapports suivis dans un dépôt public, 43 dans tout l'historique, portant sur des sites tiers. Un ancien rapport contient un cookie `_csrf`. [testé] | Fait le 22 décembre 2026 : retirés du suivi et de l'historique des branches, à la demande du propriétaire. |
| M10 | `main.py:151-155`, `headers_scanner.py:70-72` | Les en-têtes reçus sont écrits tels quels, cookies compris. [lu] | Masquage central avant tout affichage ou écriture. |
| M11 | `main.py:303` | Question finale obligatoire : en CI, `EOFError` et code 1. [testé] | Mode interactif seulement sur demande. |

### Basse

| ID | Fichier:ligne | Constat | Correction |
|---|---|---|---|
| B1 | `main.py:275`, `:284` | Clés `scan_ssrf` et `rec_scan`, différentes de celles de `--full`. Les données sont présentes, sous un autre nom. [testé] | Modèle `Finding` commun. |
| B2 | `main.py:127` | `--silent` ne retire qu'une ligne de `--full`. [testé] | Journalisation à niveaux. |
| B3 | `core/utils.py:98`, `:108`, `:124` | Trois fonctions jamais appelées. L'une envoie un POST. [lu] | Supprimer. |
| B4 | `ssrf_scanner.py:24` | `100.100.100.200` est annoté Azure ; c'est l'adresse de métadonnées d'Alibaba Cloud. [lu] | Corriger si conservé. |
| B5 | `README.md:29`, `:138`, `:190` | La commande `webhawk` n'existe pas ; `docker run … webhawk https://…` échoue [testé]. « Usage éducatif uniquement » contredit la licence MIT et l'objectif du projet. | README réécrit en phase 6, corrections urgentes en phase 2. |
| B6 | `Dockerfile:1-11`, `docker-compose.yml:8` | Exécution en root, outils inutiles (nano, vim, nmap), Python 3.10 vieillissant, dépôt entier monté. [lu] | Image minimale, utilisateur dédié, Python maintenu. |

## 5. Branche `copilot/full-audit-and-fix`

### Mesures comparées

| Essai | `main` | Copilot |
|---|---|---|
| Requêtes, page avec un lien et un formulaire | 867 | 2 195 |
| dont LFI | 28 | 756 |
| dont POST | 216 | 306 |
| Faux signalements LFI, page « on line » | 28 | 756 |
| Faux signalements de répertoires, SPA saine | 528 | 954 |
| Requêtes d'attaque vers un site tiers (XSS et RCE) | 57 | 158 |
| `--full` va au bout avec un lien relatif | non | oui |

### À reprendre

- L'isolation des modules et l'affichage des erreurs (`run_scan`, `main.py:82-88`).
- Les clés de rapport unifiées.
- `normalize_target` sans récursion, à compléter pour le port (M1).
- L'échappement HTML dans la preuve CSRF (`csrf_scanner.py:68-88`).
- La liste élargie de jetons CSRF (`csrf_scanner.py:35-37`).
- Le contrôle `isinstance(data, dict)` sur les réponses API et la condition cookies rétablie (`idor_scanner.py`).
- Le scan de ports parallèle, avec un débit limité.
- Le Dockerfile non root avec `ENTRYPOINT`.
- `requirements.txt` comme base du futur `pyproject.toml`. `lxml` n'y sert plus : tous les modules utilisent `html.parser`.

### À corriger avant reprise

- `core/config.py` : l'idée d'une session commune est bonne, mais ni périmètre, ni débit, ni délai appliqué (`timeout` est reçu puis ignoré, `:38-45`).
- `docker-compose.yml` : avec l'utilisateur non root, l'écriture dans `./reports` est refusée si le dossier de l'hôte ne lui appartient pas. [testé avec un montage équivalent]
- IDOR : un lien relatif n'arrête plus le scan, mais n'est toujours pas testé, et l'erreur est masquée (`:108-109`). Le premier nombre de l'URL est modifié : `/v1/item?id=5` devient `/v0/`, `/v2/`, `/v101/`, tous déclarés exploitables. [testé]
- Serveur injoignable : tous les en-têtes sont déclarés manquants (`headers_scanner.py:86-88`), donc une panne devient sept constats. [testé]

### À rejeter

- `DROP TABLE` et `xp_cmdshell`, toujours présents (`sql_scanner.py:16`).
- La rotation de faux User-Agents « to avoid fingerprinting and blocking » (`core/config.py:9-19`) : contraire à la règle d'un scanner identifiable.
- `verify_ssl=False` par défaut (`core/config.py:38`). C'est une régression : en-têtes, IDOR et CSRF vérifiaient le certificat sur `main`. `--ignore-ssl` reste sans effet. [testé]
- La signature RCE `"Linux"` (`rce_scanner.py:32`) : toute page citant Linux est déclarée vulnérable. [testé]
- Le délai dépassé interprété comme une RCE possible (`rce_scanner.py:111-114`).
- L'extension des listes de payloads, sans gain de fiabilité mesuré.
- `check_sensitive_requests` : la nouvelle condition conclut toujours « vulnérable » sur une page vide. [testé]

La description de la PR #1 affirme que la virgule manquante faisait perdre six signatures LFI. C'est inexact : seules deux chaînes étaient fusionnées, et la casse les rendait déjà inactives.

## 6. Référentiels retenus

Vérifiés en ligne le 22 décembre 2026 :

- **OWASP Top 10:2025** : [liste officielle](https://top10.owasp.org/2025/0x00_2025-Introduction/)
- **OWASP API Security Top 10:2023** : [liste officielle](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
- **OWASP GenAI LLM Top 10 2026** : [publication](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/), [source Markdown](https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/README.md)
- **OWASP Top 10 for Agentic Applications** (ASI01 à ASI10) : [annonce](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)
- **MITRE ATT&CK v20** (13 octobre 2026) : [versions](https://attack.mitre.org/resources/updates/)

Seuls les intitulés ont été consultés. Le contenu détaillé des guides IA sera lu en phase 5, avant d'écrire les tests.

ATT&CK décrit le comportement d'attaquants, pas une liste de failles web. WebHawk s'en servira comme étiquette (« ce que cette faille permettrait »), pas comme mesure de couverture. La couverture sera mesurée avec l'OWASP. Correspondance proposée :

| Domaine WebHawk | OWASP | ATT&CK |
|---|---|---|
| SQLi, RCE, LFI | A05:2025 (LFI : A01) | T1190 |
| XSS | A05:2025 | T1059.007, T1539 |
| SSRF | A01:2025, API7:2023 | T1190, T1552.005 |
| Contrôle d'accès, IDOR, tenants | A01:2025, API1, API3 et API5:2023 | T1190 |
| Authentification, JWT, OAuth | A07:2025, API2:2023 | T1078, T1528, T1606 |
| Secrets exposés | A02:2025 ou A04:2025 selon le cas | T1552.001 |
| Composants vulnérables | A03:2025 | T1190, T1195.001 |
| Ports et fichiers exposés | A02:2025 | T1046, T1595.003 |
| Applications IA | LLM01 à LLM10:2026, ASI01 à ASI10 | à établir en phase 5 |

Cette correspondance est une proposition d'auteur, à confirmer règle par règle lors de l'implémentation.

## 7. Plan

Une branche et une PR par phase. Chaque phase se termine par des résultats de tests réels et attend une validation.

### Phase 2 : sûreté et fondations

1. `pyproject.toml`, commande `webhawk`, pytest, ruff, CI.
2. Suppression des payloads destructifs et test anti-retour (C1, C2, C5, M5).
3. Fichier de périmètre obligatoire et client HTTP unique : domaines, exclusions, redirections, TLS, débit, budget, journal, User-Agent `WebHawk/<version>` (C4, M1, M3).
4. Mode passif par défaut, `--active`, option séparée pour les formulaires modifiants, `--dry-run`, arrêt propre (C3, M11).
5. Modèle `Finding`, interface de plugin, orchestrateur qui isole et consigne les erreurs (H1, B1, B2).
6. Masquage des secrets ; `reports/` hors de Git (M4, M9, M10).
7. **Responsabilité** : `DISCLAIMER.md`, rappel au lancement, et référence d'autorisation exigée dans le fichier de périmètre puis reprise dans le rapport.
8. Dockerfile et corrections urgentes du README (B5, B6).

*Fini quand* : un test prouve qu'aucune requête ne sort du périmètre, même par redirection, et que la CI est verte.

### Phase 3 : fiabiliser l'existant

Crawler borné (y compris routes trouvées dans le JavaScript), réponses de référence, marqueurs uniques, double confirmation. Un cas vulnérable et un cas sain par module. Mesure des faux positifs sur Juice Shop, DVWA et WebGoat en Docker (H2 à H12, M2, M6 à M8).

`--all` remplace `--full` : il exécute tous les modules autorisés jusqu'au bout, sauf budget atteint ou arrêt demandé, et peut reprendre un scan interrompu.

*Fini quand* : les cas de cet audit sont devenus des tests, et zéro faux positif sur les cas sains.

### Phase 4 : SaaS modernes

Dans l'ordre : scans authentifiés ; isolation entre comptes et tenants ; OpenAPI et GraphQL ; JWT, OAuth/OIDC, cookies, CORS, CSP ; secrets dans le JavaScript et les source maps (jamais utilisés) ; composants vulnérables ; configurations cloud exposées.

### Phase 5 : applications IA

Lecture préalable des guides OWASP, puis tests avec budget de tokens, marqueurs inoffensifs, outils factices et taux de réussite sur N répétitions. Ajout d'une correspondance avec ATT&CK si elle est pertinente.

### Phase 6 : rapports et communauté

JSON, SARIF, HTML et **PDF** produit à partir du HTML. Chaque constat porte un identifiant stable, la preuve, la remédiation, les étiquettes CWE, OWASP et ATT&CK, et **la commande qui reteste ce seul point** : un agent peut ainsi corriger, relancer et vérifier en boucle. Documentation, modèles et issues pour contributeurs.

### Ce que l'outil ne pourra pas promettre

Aucun scanner ne trouve toutes les failles. La logique métier, la conception et la journalisation (A06 et A09:2025) échappent largement à un test externe. Chaque rapport comportera donc une section « ce qui n'a pas été testé », et jamais la mention « sécurisé ».

De même, un avertissement réduit le risque du créateur sans le supprimer. La licence MIT exclut déjà les garanties et la responsabilité (`LICENSE`). Les garde-fous techniques aident en plus à montrer une finalité légitime. En France, l'article 323-3-1 du Code pénal encadre la mise à disposition de tels outils ; son texte officiel n'a pas pu être consulté pendant cet audit. À faire vérifier, avec l'avertissement final, par un juriste.
