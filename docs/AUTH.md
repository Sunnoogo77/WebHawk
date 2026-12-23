# Scan connecté

WebHawk peut scanner une application en étant connecté, avec un ou plusieurs comptes de test.

## 1. Créer des comptes de test

Utilisez des comptes créés pour l'audit, jamais un vrai compte client.
Deux comptes de deux organisations différentes permettent de tester l'isolation entre clients.

## 2. Récupérer leurs identifiants

Connectez-vous dans un navigateur, ouvrez les outils de développement (F12), onglet Réseau,
et copiez l'en-tête `Authorization` ou les cookies de session d'une requête.

## 3. Écrire `auth.toml`

```toml
[[account]]
name = "alice"
headers = { Authorization = "Bearer eyJ..." }
cookies = { session = "..." }
# Texte qui n'apparaît que dans les données d'alice : son e-mail, le nom de son organisation.
marker = "alice@test.local"
# Pages qui n'appartiennent qu'à alice.
own = ["/api/orders/12", "/settings/billing"]

[[account]]
name = "bob"
cookies = { session = "..." }
marker = "bob@test.local"
own = ["/api/orders/40"]
```

Ce fichier contient des secrets : `.gitignore` exclut déjà `auth*.toml`.

## 4. Lancer le scan

```sh
webhawk scan https://app.exemple.fr --all --active --auth auth.toml
```

Le premier compte sert à explorer le site. Le module `tenant` lit ensuite chaque page `own`
avec l'autre compte et sans connexion. Si le `marker` du propriétaire apparaît, la fuite est
confirmée (vérifiée deux fois).

## Ce qui est garanti

- Le rapport et le journal ne contiennent que les noms des comptes, jamais les cookies ni les en-têtes.
- Chaque compte a sa propre session : les cookies de l'un ne passent jamais à l'autre.
- `tenant` ne fait que des lectures (GET).
- Les pages de déconnexion et les formulaires de mot de passe ne sont jamais envoyés.
