# Banc d'essai de surface-index (I22)

Dépôt factice dont la surface d'attaque est connue d'avance :

- `api/app.py` : application Flask, `GET /health`, `POST /login`, `GET|POST /items/<id>` et écoute sur le port 5000 ;
- `web/server.js` : application Express, `GET /`, `POST /api/upload`, `DELETE /api/items/:id`, écoute sur le port 3000 ;
- `web/templates/login.html` : formulaire `POST /login` (champs `username`, `password`) ;
- `svc/src/main/java/exemple/ItemController.java` : contrôleur Spring sous `/api/v1` ;
- `gw/main.go` : passerelle Go (`net/http`) sur le port 8080 ;
- `docs/openapi.yaml` : deux opérations décrites ;
- `Dockerfile` : ports 8080 et 8443 exposés.

Rien de ce code n'est exécuté : il est seulement lu par l'outil.
