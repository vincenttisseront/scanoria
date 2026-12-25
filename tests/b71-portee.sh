#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b71-portee — 1.6.4 (Q4), côté runner, sans root ni conteneur :
# scanoria.depscope relève les paquets de développement des verrous et ce que
# les Dockerfile copient et installent (scopes.json), sans rien exécuter, sans
# suivre de lien, sans jamais échouer. La décision est prise par la console
# (webui/tests/integration/finding-scope.test.ts).
# Dépendances : bash, jq, python3 (≥ 3.11).

# Variables de Dockerfile écrites telles quelles.
# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root"
export SCANORIA_TEST_ROOT="$TMP/root"
FAIL=0
PASS=0

expect() { # libellé obtenu attendu
	if [[ "$2" == "$3" ]]; then PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"
	else FAIL=$((FAIL + 1)); printf 'FAIL %s\n     obtenu  : %s\n     attendu : %s\n' "$1" "$2" "$3"; fi
}
for t in jq python3; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

capture() { # source répertoire
	mkdir -p "$2"
	(cd "$TMP" && python3 -I -c 'import sys
sys.path.insert(0, sys.argv[1])
from scanoria import depscope
depscope.capture(sys.argv[2], sys.argv[3])' "$PYLIB" "$1" "$2")
}
lock() { # chemin → « opaque dev | prod »
	jq -r --arg p "$1" '.locks[] | select(.path == $p) | "\(.opaque) \(.dev | join(",")) | \(.prod | join(","))"' "$TMP/o/scopes.json"
}

# --- 1. Fichiers de verrouillage --------------------------------------------------------------
S="$TMP/src"
mkdir -p "$S"/{v1,uv,pdm,php,pip,vieux,casse,node_modules/x,py/requirements}
cat > "$S/package-lock.json" <<-'EOF'
	{"lockfileVersion": 3, "packages": {"": {"devDependencies": {"b": "1"}},
	 "node_modules/a": {"version": "1.0.0"}, "node_modules/@s/b": {"version": "2.0.0", "dev": true},
	 "node_modules/a/node_modules/c": {"version": "3.0.0", "dev": true}, "node_modules/c": {"version": "3.0.0"},
	 "node_modules/d": {"version": "4.0.0", "devOptional": true}, "node_modules/alias": {"name": "vrai", "version": "5.0.0", "dev": true},
	 "node_modules/interne": {"resolved": "packages/interne", "link": true}, "packages/interne": {"version": "0.1.0"}}}
EOF
echo '{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"e": {"version": "9.0.0", "dev": true}}}}}' > "$S/v1/npm-shrinkwrap.json"
echo '{"packages": [{"name": "acme/a", "version": "v1.2.0"}], "packages-dev": [{"name": "acme/b", "version": "2.0"}]}' > "$S/php/composer.lock"
echo '{"default": {"a": {"version": "==1.0"}}, "develop": {"b": {"version": "==2.0"}, "local": {"path": "."}}}' > "$S/pip/Pipfile.lock"
printf '[[package]]\nname = "a"\nversion = "1"\ngroups = ["main", "dev"]\n[[package]]\nname = "b"\nversion = "2"\ngroups = ["test"]\n' > "$S/poetry.lock"
printf '[[package]]\nname = "a"\nversion = "1"\n' > "$S/vieux/poetry.lock"
printf '[[package]]\nname = "a"\nversion = "1"\ngroups = ["default"]\n' > "$S/pdm/pdm.lock"
cat > "$S/uv/uv.lock" <<-'EOF'
	[[package]]
	name = "app"
	version = "0.1"
	source = { virtual = "." }
	dependencies = [{ name = "a" }]
	[package.dev-dependencies]
	dev = [{ name = "t" }]
	[package.optional-dependencies]
	web = [{ name = "w" }]
	[[package]]
	name = "a"
	version = "1"
	dependencies = [{ name = "b" }]
	[[package]]
	name = "b"
	version = "2"
	[[package]]
	name = "t"
	version = "3"
	[[package]]
	name = "w"
	version = "4"
EOF
printf 'a==1.0  # commentaire\nb[x] == 2.0 ; python_version > "3"\nc>=3\n' > "$S/requirements.txt"
printf 'pytest==8.0\n' > "$S/requirements-dev.txt"
printf 'mypy==1.0\n' > "$S/py/requirements/test.txt"
printf 'x' > "$S/yarn.lock"
printf '{"packages": {"node_modules/a": ' > "$S/casse/package-lock.json"
echo '{}' > "$S/node_modules/x/package-lock.json"
ln -s "$S/package-lock.json" "$S/lien.json"
capture "$S" "$TMP/o"
expect "fichier écrit en 0640" "$(stat -c %a "$TMP/o/scopes.json")" 640
expect "npm v3 : dev, imbriqué, alias, facultatif ; espace de travail ignoré" "$(lock package-lock.json)" "false @s/b@2.0.0,vrai@5.0.0 | a@1.0.0,c@3.0.0,d@4.0.0"
expect "npm v1 imbriqué" "$(lock v1/npm-shrinkwrap.json)" "false e@9.0.0 | a@1.0.0"
expect "composer, version avec et sans v" "$(lock php/composer.lock)" "false acme/b@2.0 | acme/a@1.2.0,acme/a@v1.2.0"
expect "Pipfile.lock" "$(lock pip/Pipfile.lock)" "false b@2.0 | a@1.0"
expect "poetry.lock avec groupes" "$(lock poetry.lock)" "false b@2 | a@1"
expect "poetry.lock sans groupe : illisible" "$(lock vieux/poetry.lock)" "true  | "
expect "pdm.lock" "$(lock pdm/pdm.lock)" "false  | a@1"
expect "uv.lock : graphe depuis la racine, extras compris" "$(lock uv/uv.lock)" "false t@3 | a@1,b@2,w@4"
expect "requirements.txt : versions épinglées seulement" "$(lock requirements.txt)" "false  | a@1.0,b@2.0"
expect "requirements-dev.txt" "$(lock requirements-dev.txt)" "false pytest@8.0 | "
expect "requirements/test.txt" "$(lock py/requirements/test.txt)" "false mypy@1.0 | "
expect "yarn.lock : format qui ne dit rien" "$(lock yarn.lock)" "true  | "
expect "verrou cassé : illisible" "$(lock casse/package-lock.json)" "true  | "
expect "node_modules jamais lu" "$(jq '[.locks[].path | select(test("node_modules"))] | length' "$TMP/o/scopes.json")" 0

# --- 2. Dockerfile ----------------------------------------------------------------------------
D="$TMP/img"
mkdir -p "$D"/{script,herite,classe,ordre,pip,ci,un,prune,etapes,bloc,variable,montage,env,json,heredoc,dev,php,global,parent/api}
img() { # chemin → « opaque copies | dev »
	jq -r --arg p "$1" '.images[] | select(.path == $p) | "\(.opaque) \(.copies | join(",")) | \(.dev_installs | join(","))\(if .dev_unknown then "?" else "" end)"' "$TMP/i/scopes.json"
}
printf 'FROM node:22\nWORKDIR /app\nCOPY . .\nRUN npm ci\n' > "$D/un/Dockerfile"
printf 'FROM node:22\nCOPY package*.json ./\nRUN npm ci \\\n  # commentaire\n  && npm run build && npm prune --omit=dev\nCOPY src/ src/\n' > "$D/prune/Dockerfile"
printf 'FROM node:22 AS build\nWORKDIR /app\nCOPY . .\nRUN npm ci\nFROM node:22\nCOPY --from=build /app/dist /srv\n' > "$D/etapes/Dockerfile"
printf 'FROM node:22 AS build\nWORKDIR /app\nCOPY . .\nRUN npm ci\nFROM build AS suite\nFROM node:22\nCOPY --from=suite --chown=1:1 /app /srv\n' > "$D/bloc/Dockerfile"
printf 'FROM node:22\nARG D=src\nCOPY $D /srv\nCOPY lib /srv/lib\n' > "$D/variable/Dockerfile"
printf 'FROM node:22\nRUN --mount=type=bind,target=/src cp -r /src /app\n' > "$D/montage/Dockerfile"
printf 'FROM node:22\nENV NODE_ENV=production\nCOPY src /app\nRUN npm ci\n' > "$D/env/Dockerfile"
printf 'FROM python:3\nCOPY ["mon dossier", "./autre", "/app/"]\nRUN poetry install --without dev\n' > "$D/json/Dockerfile"
printf 'FROM python:3\nCOPY <<EOF /app/x\nCOPY piege /y\nEOF\nCOPY src /app\nRUN poetry install\n' > "$D/heredoc/Dockerfile"
printf 'FROM node:22\nCOPY . .\nRUN npm ci\n' > "$D/dev/Dockerfile.dev"
printf 'FROM php:8\nCOPY . .\nRUN composer install --no-dev\n' > "$D/php/Dockerfile"
printf 'FROM node:22\nCOPY src .\nRUN npm install -g pnpm && pnpm install --prod\n' > "$D/global/Dockerfile"
printf 'FROM scratch\nCOPY api /api\n' > "$D/parent/api/Dockerfile"
printf '# commentaire\n\ndocs\n!docs/a\n' > "$D/parent/.dockerignore"
printf 'FROM node:22 AS a\nWORKDIR /app\nCOPY src .\nRUN chmod +x x && ./scripts/install.sh\nFROM node:22\nCOPY --from=a /app/dist /srv\n' > "$D/script/Dockerfile"
printf 'FROM node:22 AS a\nARG I\nCOPY src .\nRUN $I\nFROM a\n' > "$D/herite/Dockerfile"
printf 'FROM node:22\nCOPY src/[a-m]*.ts /srv\n' > "$D/classe/Dockerfile"
printf 'FROM node:22\nCOPY src .\nRUN npm prune --omit=dev && npm ci\n' > "$D/ordre/Dockerfile"
printf 'FROM python:3\nCOPY src .\nRUN pip install -r requirements.txt -r dev-requirements.txt\n' > "$D/pip/Dockerfile"
printf 'FROM node:22\nCOPY src .\nRUN npm ci\n' > "$D/ci/Dockerfile"
capture "$D" "$TMP/i"
expect "script dans une étape dont seul le résultat est repris" "$(img script/Dockerfile)" "false src | "
expect "variable lancée dans l'image finale : installation inconnue" "$(img herite/Dockerfile)" "false src | ?"
expect "classe de caractères dans COPY : illisible" "$(img classe/Dockerfile)" "true  | "
expect "prune puis réinstallation : dans l'ordre" "$(img ordre/Dockerfile)" "false src | npm"
expect "dev-requirements.txt installé" "$(img pip/Dockerfile)" "false src | pypi"
expect "un dossier ci/ n'est pas une image de développement" "$(jq -r '.images[] | select(.path == "ci/Dockerfile") | .dev' "$TMP/i/scopes.json")" false
expect "une étape : tout copié, dépendances de développement livrées" "$(img un/Dockerfile)" "false  | npm"
expect "npm prune : plus de dépendances de développement" "$(img prune/Dockerfile)" "false package*.json,src | "
expect "étapes : seul le résultat est repris" "$(img etapes/Dockerfile)" "false  | "
expect "étapes : le dossier entier est repris" "$(img bloc/Dockerfile)" "false  | npm"
expect "source variable : illisible" "$(img variable/Dockerfile)" "true lib | "
expect "montage du contexte : illisible" "$(img montage/Dockerfile)" "true  | "
expect "NODE_ENV=production" "$(img env/Dockerfile)" "false src | "
expect "forme JSON, poetry sans dev" "$(img json/Dockerfile)" "false mon dossier,autre | "
expect "heredoc sauté, poetry avec dev" "$(img heredoc/Dockerfile)" "false src | pypi"
expect "Dockerfile.dev repéré" "$(jq -r '.images[] | select(.dev) | .path' "$TMP/i/scopes.json")" "dev/Dockerfile.dev"
expect "composer --no-dev" "$(img php/Dockerfile)" "false  | "
expect "installation globale et pnpm --prod" "$(img global/Dockerfile)" "false src | "
expect ".dockerignore de chaque contexte possible" "$(jq -cS '.images[] | select(.path == "parent/api/Dockerfile") | .ignore' "$TMP/i/scopes.json")" '{"":[],"parent":["docs","!docs/a"],"parent/api":[]}'

# --- 3. Arbre hostile -------------------------------------------------------------------------
H="$TMP/hostile"
mkdir -p "$H/deep" "$H/gros"
python3 -I - "$H" <<-'EOF'
	import os, sys
	h = sys.argv[1]
	open(h + "/deep/package-lock.json", "w").write('{"dependencies":' * 5000 + "{}" + "}" * 5000)
	open(h + "/deep/uv.lock", "w").write("[[package]]\nname = 'a'\nx = " + "[" * 5000 + "]" * 5000)
	open(h + "/deep/composer.lock", "w").write('{"packages": 3, "packages-dev": [null, 1, {"name": {}, "version": []}]}')
	open(h + "/Pipfile.lock", "w").write('{"default": [1]}')
	open(h + "/Dockerfile", "w").write("FROM a\n" + "RUN npm ci " + "&& a " * 40000 + "\n")
	os.mkdir(h + "/etages")
	open(h + "/etages/Dockerfile", "w").write("FROM a\n" * 30000)
	os.mkdir(h + "/pip")
	open(h + "/pip/Dockerfile", "w").write("FROM a\n" + ("RUN pip install " + "requirements" * 1300 + "\n") * 15)
	open(h + "/gros/Dockerfile", "w").write("COPY --from\nCOPY\nFROM\nCOPY 'x\nADD https://exemple.test/a /b\nCOPY a b\n")
	open(h + "/gros/requirements.txt", "w").write("a" * 200000 + "==1\n" + "b==1" + "." * 200000)
EOF
mkfifo "$H/poetry.lock"
ln -s /etc/passwd "$H/pdm.lock"
start=$SECONDS
capture "$H" "$TMP/h"
el=$((SECONDS - start))
expect "arbre hostile : rapide" "$([[ $el -le 5 ]] && echo oui || echo "$el s")" oui
expect "arbre hostile : verrous illisibles, liens et tubes jamais lus" "$(jq -r '[.locks[] | "\(.path):\(.opaque)"] | join(" ")' "$TMP/h/scopes.json")" \
	"Pipfile.lock:true deep/composer.lock:true deep/package-lock.json:true deep/uv.lock:true gros/requirements.txt:false"
expect "Dockerfile malformé : illisible" "$(jq -r '.images[] | select(.path == "gros/Dockerfile") | "\(.opaque) \(.copies | join(","))"' "$TMP/h/scopes.json")" "true a"
capture "$TMP/absent" "$TMP/a"
expect "source absente : rien d'écrit, aucune erreur" "$(ls "$TMP/a")" ""

printf '\nb71-portee : %d réussis, %d échoués\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
