# Mesures de fiabilité (phase 3)

Mesuré le 22 décembre 2026, version 2.0.0a1, sur des applis vulnérables lancées en local dans Docker.
Aucun site externe. Scripts : `scope-*.toml`, `dvwa.py` et `webgoat.py` (hors dépôt).

## Résumé

| Appli | Vraies failles trouvées | Faux positifs | Failles connues manquées |
|---|---|---|---|
| DVWA, niveau `low` (vulnérable) | 9 | 0 | XSS DOM, SQLi aveugle |
| DVWA, niveau `impossible` (sain) | 0 | **0** | sans objet |
| WebGoat, leçons SQL | 11 (SQLi) | 0 | XSS des leçons (réponses JSON) |
| Juice Shop, page d'accueil | 0 injection | 0 | toutes : l'API n'apparaît pas dans le HTML |
| Juice Shop, `/rest/products/search?q=apple` | 1 (SQLi) | 0 | aucune sur cette URL |

## DVWA

Connecté en `admin`, avec `--active --allow-forms`. Une page de départ par leçon, exploration comprise.

- `low` : SQLi (`id`, `username`), XSS réfléchi (`name`), XSS stocké (`txtName`, `mtxMessage`),
  XSS via CSP (`include`), traversée de chemin (`page`), injection de commande (`ip`), CSRF.
- `impossible` : aucun constat d'injection. Le même code, protégé, ne déclenche rien.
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
- La lecture d'OpenAPI et l'exploration de l'API sont prévues en phase 4.

## Limites de ces mesures

- Petit échantillon : 3 applis, quelques dizaines de points d'entrée.
- DVWA et WebGoat ont demandé une connexion faite par script : les scans authentifiés arrivent en phase 4.
- Un faux positif reste possible sur une appli qui affiche une erreur SQL selon le nombre de guillemets
  sans être vulnérable. Cas jamais rencontré ici.
