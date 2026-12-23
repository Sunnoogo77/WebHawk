# Contribuer à WebHawk

Merci ! Toute aide compte : un bug signalé, une doc plus claire, un nouveau module.

## Les trois règles

1. **Jamais destructif.** Un test détecte et prouve avec l'impact minimal. Pas d'exploitation,
   de suppression, de persistance, d'exfiltration ni de contournement de WAF. Une PR qui en
   ajoute sera refusée.
2. **Tests locaux uniquement.** Les tests automatiques ne contactent que `127.0.0.1`
   (`tests/conftest.py` l'impose). Pour essayer à la main, utilisez une appli vulnérable en
   Docker (Juice Shop, DVWA, WebGoat) ou `labs/fake_ai.py`, jamais un site tiers.
3. **Rien sans preuve.** Un nouveau test vient avec un cas vulnérable et un cas sain.

## Installer

```sh
git clone https://github.com/Sunnoogo77/WebHawk.git
cd WebHawk
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Vérifier avant d'envoyer

```sh
pytest
ruff check .
ruff format --check .
```

## Proposer une modification

1. Ouvrez d'abord une issue pour un changement important.
2. Créez une branche : `git checkout -b ma-modification`.
3. Faites de petits commits qui disent pourquoi.
4. Ouvrez une pull request et remplissez le modèle.

Pour écrire un module, suivez [docs/MODULE.md](docs/MODULE.md).

## Style

- Python 3.11+, typé quand c'est utile, `ruff` comme référence.
- Messages, rapports et docs en français simple. Le code et ses noms restent en anglais.
- Toute requête passe par `ctx.client` : c'est lui qui applique le périmètre, le budget et le débit.
