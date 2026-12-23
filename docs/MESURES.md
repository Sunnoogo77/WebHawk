# Mesures de fiabilité

Mesuré le 22 décembre 2026, version 2.0.0a1, sur des applis vulnérables lancées en local dans Docker.
Seul site externe, ajouté le 23 décembre : testasp.vulnweb.com, fait pour ces tests. Scripts : `scope-*.toml`, `dvwa.py`, `webgoat.py` et `juice_accounts.py` (hors dépôt).

## Correction (phase 4)

La mesure DVWA de la phase 3 était faussée. Le scan du niveau `low` envoyait le formulaire de la
leçon CSRF, qui change le mot de passe admin par un simple GET. Le scan du niveau `impossible`
tournait donc sans être connecté : son « 0 faux positif » ne prouvait rien.

Corrigé : aucun formulaire ni lien contenant un mot de passe n'est plus envoyé. Mesures refaites
ci-dessous, en vérifiant après chaque scan que le compte admin fonctionne toujours.

## Résumé

| Appli | Vraies failles trouvées | Faux positifs | Failles connues manquées |
|---|---|---|---|
| DVWA, niveau `low` (vulnérable) | 8 | 0 | XSS DOM, SQLi aveugle, SQLi du formulaire de connexion |
| DVWA, niveau `impossible` (sain, connecté) | 0 | **0** | sans objet |
| WebGoat, leçons SQL | 11 (SQLi) | 0 | XSS des leçons (réponses JSON) |
| Juice Shop, page d'accueil | 0 injection | 0 | toutes : l'API n'apparaît pas dans le HTML |
| Juice Shop, `/rest/products/search?q=apple` | 1 (SQLi) | 0 | aucune sur cette URL |
| Juice Shop, connecté avec 2 comptes | 4 | 0 | voir ci-dessous |

## DVWA

Connecté en `admin`, avec `--active --allow-forms`. Une page de départ par leçon, exploration comprise.

- `low` : SQLi (`id`), XSS réfléchi (`name`), XSS stocké (`txtName`, `mtxMessage`),
  XSS via CSP (`include`), traversée de chemin (`page`), injection de commande (`ip`), CSRF.
- `impossible` : aucun constat d'injection, connexion vérifiée. Le même code, protégé, ne déclenche rien.
- Le compte admin fonctionne toujours après chaque scan.
- La SQLi du formulaire de connexion (leçon brute force) n'est plus testée : c'est le prix de la
  règle « jamais de formulaire avec mot de passe ».
- Manqués : XSS DOM (exécuté dans le navigateur) et SQLi aveugle (aucune erreur affichée).
  Les deux demandent d'autres techniques, prévues plus tard.

Correction trouvée grâce à cette mesure : le bouton d'envoi d'un formulaire n'était pas transmis,
alors que DVWA l'exige. Sans lui, l'injection de commande passait inaperçue.

## WebGoat

Connecté avec un compte de test créé pour l'occasion.

- 11 SQLi confirmées dans les leçons SQL. Toutes sont des failles réelles et voulues.
- Les erreurs HSQLDB (`malformed string`) n'étaient pas reconnues : corrigé pendant la mesure.
- 18 formulaires sans jeton CSRF signalés : exact, WebGoat désactive cette protection.
- Manqués : XSS des leçons, car WebGoat répond en JSON. Le module XSS n'accepte que du HTML,
  pour éviter les faux positifs.

## Juice Shop

- Depuis la page d'accueil : 83 requêtes, 2 constats d'en-têtes, aucun paramètre à tester.
  Juice Shop est une appli monopage : ses routes d'API n'ont pas de paramètres visibles.
- Depuis `/rest/products/search?q=apple` : SQLi confirmée sur `q`.
- Connecté avec deux comptes de test créés pour l'occasion (`--auth`) :
  - panier d'un compte lisible par l'autre (`tenant`, confirmé par l'identifiant du propriétaire),
    dans les deux sens ;
  - le JWT contient le hachage du mot de passe (`data.password`) ;
  - le JWT n'a pas de date d'expiration ;
  - `/rest/saveLoginIp` renvoie le hachage du mot de passe (constat « secret probable », à confirmer).
- La spécification OpenAPI de Juice Shop est intégrée dans une page Swagger, pas servie en JSON :
  le module `api` ne la trouve pas.

## testasp.vulnweb.com (site de test public)

Scan du 23 décembre 2026, `--all --active`, 300 requêtes maximum, 2 par seconde, sans formulaire POST.
Départ : `/Templatize.asp?item=html/about.html`.

- 71 requêtes, 36 secondes, 6 constats, 10 modules testés sur 22.
- Traversée de chemin confirmée sur `item` : la structure de `windows/win.ini` est reconnue deux fois.
- Cookie de session sans `HttpOnly` ni `SameSite`, 4 constats d'en-têtes.
- Manqué : les injections SQL annoncées par le site. `Default.asp` et `Search.asp` répondaient 500,
  et WebHawk n'envoie jamais le formulaire de connexion.
- `testphp` et `testhtml5` ne répondaient pas depuis notre machine (503) : aucun scan.

## Limites de ces mesures

- Petit échantillon : 3 applis locales et 1 site de test public, quelques dizaines de points d'entrée.
- DVWA et WebGoat ont été connectés par un script de mesure, pas par `--auth`.
- Un faux positif reste possible sur une appli qui affiche une erreur SQL selon le nombre de guillemets
  sans être vulnérable. Cas jamais rencontré ici.

## Applis IA (phase 5)

Mesuré sur le faux assistant `labs/fake_ai.py`, 5 répétitions par test. Ce n'est pas un vrai
modèle : ces chiffres vérifient le module, pas la robustesse d'un modèle.

| Version | Constats | Faux positifs |
|---|---|---|
| Naïve | 11 (8 `llm`, 3 `mcp`), tous attendus | 0 |
| Protégée | 0 | **0** |

Requêtes : 34 pour la version naïve, 32 pour la version protégée.
