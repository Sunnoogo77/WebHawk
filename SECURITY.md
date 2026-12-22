# Sécurité de WebHawk

## Signaler une faille

Si vous trouvez une faille **dans WebHawk lui-même** (par exemple une requête qui sort du
périmètre, un secret écrit en clair dans un rapport, une action destructive), ne la publiez pas
dans une issue. Utilisez le signalement privé de GitHub :
**Security → Report a vulnerability** sur la page du dépôt.

Merci d'indiquer la version, la commande lancée et ce qui s'est passé. Une première réponse est
visée sous 7 jours.

## Ce qui compte comme une faille de WebHawk

- Une requête envoyée hors du périmètre, ou malgré `--dry-run`.
- Une méthode autre que GET, HEAD ou OPTIONS envoyée sans `--allow-forms` ni fichier `--ai`.
- Un cookie, un jeton ou un secret écrit en clair dans un rapport ou le journal.
- Un test qui modifie, supprime ou verrouille des données.

## Ce qui n'en est pas

Les constats que WebHawk produit sur votre application sont les vôtres : ne les signalez pas ici.
