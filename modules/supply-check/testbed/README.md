# Banc d'essai du module supply-check (P4, 1.2.3)

Dépôt piégé, jamais exécuté ni installé. Noms d'hôtes en `exemple.test` (RFC 2606),
empreintes factices (`sha512-AAAA…`, `sha256:0000…`).

| Fichier | Cas attendu |
|---|---|
| `web/.npmrc` | portée privée `@exemple` sur `npm.exemple.test` |
| `web/package-lock.json` | `@exemple/ui` résolu sur le registre public (confusion), `exemple-outils-maison` sans portée servi par le registre privé à côté du public (confusion), `exemple-ancien` en `http://` et sans empreinte |
| `web/package.json` | `reqeust` et `cross_env` (typosquats de `request` et `cross-env`) |
| `api/requirements.txt` | `--extra-index-url` (confusion) |
| `api/pyproject.toml` | source Poetry `supplemental` (confusion), `reqests` (typosquat de `requests`) |
| `api/poetry.lock` | `exemple-sans-hash` sans empreinte |
| `Dockerfile` | `python:3.13-slim` et `nginx:latest` non épinglés ; `scratch`, l'étape `build` et l'image épinglée ne sont pas signalés |

Les typosquats ne figurent que dans des manifestes dont le lockfile ne les contient pas : le graphe de
dépendances de la forge lit le lockfile et ne les prend pas pour de vraies dépendances.
