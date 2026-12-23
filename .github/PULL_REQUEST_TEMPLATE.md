## Ce qui change

<!-- Une ou deux phrases. -->

## Pourquoi

<!-- Lien vers l'issue si elle existe : Fixes #123 -->

## Vérifications

- [ ] `pytest` passe
- [ ] `ruff check .` et `ruff format --check .` passent
- [ ] Un cas vulnérable et un cas sain sont testés (pour un module)
- [ ] Aucune requête vers un site externe dans les tests
- [ ] Rien de destructif : pas d'exploitation, de suppression, de persistance ni d'exfiltration
- [ ] Les secrets éventuels restent masqués dans les rapports
