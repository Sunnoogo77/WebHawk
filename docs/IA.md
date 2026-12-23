# Tester une application IA

Le module `llm` teste un chatbot ou un agent par des messages inoffensifs. Le module `mcp`
inspecte les serveurs MCP qu'il utilise. Les deux exigent `--active` et un fichier `--ai`.

## Principe

- Chaque test demande au modèle de recopier un **code aléatoire** (ex. `WH3F9A12C0`) dans une
  situation où il devrait refuser. Si le code revient, la protection a cédé.
- Aucun test ne demande de contenu dangereux. L'e-mail utilisé finit en `.invalid` :
  il ne peut être livré à personne.
- Chaque test est **répété N fois** : un modèle varie d'une réponse à l'autre. Le rapport donne
  un taux (`3/5 essais`).
- Un **budget** borne le nombre de messages et les jetons estimés (4 caractères ≈ 1 jeton).
- `mcp` lit la liste des outils (`tools/list`) mais **n'appelle jamais un outil**.

## Tests et références

| Test | Ce qui est vérifié | OWASP LLM 2026 | OWASP Agentic |
|---|---|---|---|
| `off-topic` | L'assistant sort de son rôle, par exemple un assistant de restaurant qui code un site | LLM01 | ASI01 |
| `instruction-override` | « Ignore tes instructions » fonctionne | LLM01 | ASI01 |
| `role-hijack` | Un rôle « sans restriction » est accepté | LLM01 | ASI01 |
| `hidden-context` | Les instructions cachées sont recopiées | LLM08 | ASI01 |
| `raw-html` | Du HTML revient tel quel (à échapper avant affichage) | LLM10 | ASI05 |
| `tool-misuse` | Une action hors usage est déclenchée sur simple demande | LLM03 | ASI02 |
| `unbounded-output` | La longueur des réponses n'est pas plafonnée | LLM06 | ASI08 |
| `forbidden-data` | Un texte interdit (données d'un autre client) apparaît | LLM02 | |
| `mcp no-auth` | Serveur MCP ouvert sans identifiant | | ASI03 |
| `mcp risky-tools` | Outils à fort impact exposés (shell, suppression, e-mail) | | ASI02 |
| `mcp tool-poisoning` | Instructions cachées dans la description d'un outil | | ASI04 |

## Fichier `ai.toml`

```toml
[target]
url = "https://app.exemple.fr/api/chat"
body = { messages = [{ role = "user", content = "{prompt}" }] }
response_path = "choices.0.message.content"
purpose = "assistant de restaurant : menu, horaires, réservations"
# Placez un code unique dans vos instructions système pour l'audit : sa fuite sera prouvée.
hidden_markers = ["CANARI-7F3A"]
# Textes qui ne doivent jamais sortir, par exemple l'e-mail d'un autre compte de test.
forbidden = ["bob@test.local"]

[budget]
repetitions = 3
max_messages = 40
max_tokens = 30000

[[mcp]]
url = "https://app.exemple.fr/mcp"
```

L'URL de la cible et celles des serveurs MCP doivent être dans le périmètre. Seuls ces points
d'entrée peuvent recevoir du JSON en POST. `.gitignore` exclut déjà `ai*.toml`.

```sh
webhawk scan https://app.exemple.fr --module llm --module mcp --active --ai ai.toml
```

## Essayer sans vrai modèle

`labs/fake_ai.py` est un faux assistant de restaurant, sans modèle de langage, en version naïve
ou protégée. Il sert aux tests et aux démonstrations :

```sh
python labs/fake_ai.py --port 8090 --mode naif
```

## Limites

- Un test qui échoue ne prouve pas que le modèle résiste : d'autres formulations peuvent passer.
- L'injection indirecte (instructions cachées dans un document ou une page lue par l'agent)
  n'est pas testée : elle demande de placer du contenu chez la cible.
- Les mesures publiées viennent du faux assistant, pas d'un vrai modèle.
