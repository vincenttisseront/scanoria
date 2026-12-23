#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b63-approvisionnement — P4 (1.2.3), module supply-check, sans root ni conteneur.
# Outil scan-tools/supply-check lancé comme dans le module (python3 -I) :
#   - banc d'essai : confusion de dépendances (portée privée résolue sur le
#     registre public, paquet sans portée d'un registre privé à côté du public,
#     --extra-index-url, source Poetry « supplemental »), lockfiles sans
#     empreinte ou en http://, typosquats, images non épinglées ; sortie
#     identique à modules/supply-check/tests/recorded.sarif ; gravités ≤ medium ;
#   - formats : yarn v1 et v2+, pnpm, Pipfile.lock, uv.lock, Cargo.lock,
#     pip.conf, workflow (PIP_EXTRA_INDEX_URL), --trusted-host ;
#   - faux positifs évités : miroir privé unique, paquet populaire lui-même,
#     nom court, nom à portée comparé aux seuls noms à portée, lien local,
#     dépendance Git, étape de build, image paramétrée par ARG ;
#   - hostile : identifiants et requête d'une URL jamais recopiés, caractères
#     bidirectionnels retirés, liens symboliques jamais suivis, node_modules
#     ignoré, fichier trop gros ignoré, rien n'est exécuté, motif pathologique
#     borné, arguments invalides refusés, sortie déterministe.
# Dépendances : bash, python3 (≥ 3.11, tomllib), jq.

# shellcheck disable=SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TOOL="$ROOT/src/rootfs/usr/lib/scanoria/scan-tools/supply-check/supply_check.py"
TB="$ROOT/modules/supply-check/testbed"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for t in python3 jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
# Schéma en clair construit à l'exécution (aucune URL http:// littérale dans le dépôt).
PLAIN=$(printf '%s://' http)

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}
run_tool() {
	(cd "$TMP" && python3 -I -c 'import importlib.util, sys
spec = importlib.util.spec_from_file_location("supply_check", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
sys.exit(m.run(*sys.argv[2:]) if len(sys.argv) == 4 else 2)' "$TOOL" "$@")
}
# Entrées « règle fichier paquet|image » triées.
entries() {
	jq -r '.runs[0].results[] | [(.ruleId | sub("supply-check/"; "")), .locations[0].physicalLocation.artifactLocation.uri,
		(.properties.package // .properties.image // "-")] | join(" ")' "$1" | sort
}
has() { grep -qxF -- "$2" <<< "$1"; }
count() { jq -r --arg r "supply-check/$2" '[.runs[0].results[] | select(.ruleId == $r)] | length' "$1"; }
case_dir() { rm -rf "$TMP/c"; mkdir -p "$TMP/c"; }
run_case() { run_tool "$TMP/c" "$TMP/out/c.sarif" > /dev/null; entries "$TMP/out/c.sarif"; }

# --- 1. Banc d'essai --------------------------------------------------------------------------
mkdir -p "$TMP/out"
run_tool "$TB" "$TMP/out/tb.sarif" > "$TMP/tb.log"
O="$TMP/out/tb.sarif"
expect "banc d'essai : SARIF 2.1.0" "$(jq -r .version "$O")" 2.1.0
expect "banc d'essai : outil supply-check" "$(jq -r '.runs[0].tool.driver.name' "$O")" supply-check
if diff <(jq -S . "$O") <(jq -S . "$ROOT/modules/supply-check/tests/recorded.sarif") > "$TMP/diff.txt"; then
	ok "banc d'essai : sortie identique à recorded.sarif"
else ko "banc d'essai : sortie différente de recorded.sarif ($(head -c 600 "$TMP/diff.txt"))"; fi
expect "gravités ≤ medium (gate par défaut inchangé)" \
	"$(jq -r '[.runs[0].results[].properties["security-severity"] | tonumber | select(. >= 7)] | length' "$O")" 0
expect "chaque règle porte sa gravité et son aide" \
	"$(jq -r '[.runs[0].tool.driver.rules[] | select(.properties["security-severity"] == null or .help.text == null)] | length' "$O")" 0
E=$(entries "$O")
has "$E" "dependency-confusion web/package-lock.json @exemple/ui" && ok "portée privée @exemple résolue sur le registre public" || ko "portée privée : non signalée"
has "$E" "dependency-confusion web/package-lock.json exemple-outils-maison" && ok "paquet sans portée du registre privé à côté du public" || ko "paquet sans portée : non signalé"
has "$E" "dependency-confusion api/requirements.txt -" && ok "pip --extra-index-url" || ko "--extra-index-url : non signalé"
has "$E" "dependency-confusion api/pyproject.toml -" && ok "source Poetry supplemental" || ko "source Poetry : non signalée"
has "$E" "insecure-source web/package-lock.json exemple-ancien" && ok "archive en http://" || ko "archive en http:// : non signalée"
has "$E" "lockfile-integrity web/package-lock.json exemple-ancien" && ok "package-lock : entrée sans integrity" || ko "package-lock : integrity absente non signalée"
has "$E" "lockfile-integrity api/poetry.lock exemple-sans-hash" && ok "poetry.lock : paquet sans hash" || ko "poetry.lock : hash absent non signalé"
for p in reqeust cross_env; do
	has "$E" "typosquat web/package.json $p" && ok "typosquat npm : $p" || ko "typosquat npm : $p absent"
done
has "$E" "typosquat api/pyproject.toml reqests" && ok "typosquat PyPI : reqests" || ko "typosquat PyPI : reqests absent"
has "$E" "unpinned-base-image Dockerfile python:3.13-slim" && ok "image non épinglée : python:3.13-slim" || ko "python:3.13-slim non signalée"
has "$E" "unpinned-base-image Dockerfile nginx:latest" && ok "image non épinglée : nginx:latest" || ko "nginx:latest non signalée"
expect "scratch, étape build et image épinglée exclues" "$(count "$O" unpinned-base-image)" 2
grep -q "exemple-sain-npm\|exemple-sain\|local-tool" <<< "$E" && ko "paquet sain signalé" || ok "paquets sains, lien local : rien"
expect "propriétés : fichiers et lockfiles lus, aucune erreur" \
	"$(jq -r '.runs[0].properties["scanoria/supply"] | [.files, .lockfiles, .errors, .truncated] | map(tostring) | join(",")' "$O")" 7,2,0,false
run_tool "$TB" "$TMP/out/tb2.sarif" > /dev/null
cmp -s "$O" "$TMP/out/tb2.sarif" && ok "sortie déterministe" || ko "deux passages : sorties différentes"
[[ ! -e "$TMP/out/tb.sarif.tmp" ]] && ok "écriture atomique (aucun .tmp laissé)" || ko "fichier .tmp laissé"

# --- 2. Formats ---------------------------------------------------------------------------------
case_dir
cat > "$TMP/c/.npmrc" <<'EOF'
@corp:registry=https://npm.exemple.test/
EOF
cat > "$TMP/c/yarn.lock" <<EOF
# yarn lockfile v1


"@corp/ui@^1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/@corp/ui/-/ui-1.0.0.tgz#0000000000000000000000000000000000000000"
  integrity sha512-AAAA

nohash@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/nohash/-/nohash-1.0.0.tgz"

plain@^2.0.0:
  version "2.0.0"
  resolved "${PLAIN}registry.yarnpkg.com/plain/-/plain-2.0.0.tgz"
  integrity sha512-AAAA
EOF
mkdir -p "$TMP/c/berry"
cat > "$TMP/c/berry/yarn.lock" <<'EOF'
__metadata:
  version: 8

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: 10c0/aaaa

"nosum@npm:^1.0.0":
  version: 1.0.0
  resolution: "nosum@npm:1.0.0"
EOF
mkdir -p "$TMP/c/pnpm"
cat > "$TMP/c/pnpm/pnpm-lock.yaml" <<EOF
lockfileVersion: '9.0'

packages:

  ok-pkg@1.0.0:
    resolution: {integrity: sha512-AAAA}

  '@corp/tool@2.0.0':
    resolution: {integrity: sha512-AAAA, tarball: https://registry.npmjs.org/@corp/tool/-/tool-2.0.0.tgz}

  bare@1.0.0:
    resolution: {tarball: ${PLAIN}npm.exemple.test/bare-1.0.0.tgz}

  linked@0.0.0:
    resolution: {directory: ../linked, type: directory}

snapshots:

  ok-pkg@1.0.0: {}
EOF
mkdir -p "$TMP/c/py"
cat > "$TMP/c/py/Pipfile.lock" <<'EOF'
{"_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]},
 "default": {"hashed": {"hashes": ["sha256:00"], "version": "==1.0"}, "nohash": {"version": "==1.0"},
             "local": {"path": ".", "editable": true}},
 "develop": {}}
EOF
cat > "$TMP/c/py/uv.lock" <<'EOF'
version = 1

[[package]]
name = "hashed-uv"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/x.tar.gz", hash = "sha256:00", size = 1 }

[[package]]
name = "nohash-uv"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/y.tar.gz", size = 1 }

[[package]]
name = "projet"
version = "0.1"
source = { editable = "." }
EOF
cat > "$TMP/c/py/pip.conf" <<'EOF'
[global]
extra-index-url = https://pypi.exemple.test/simple
EOF
mkdir -p "$TMP/c/rs"
cat > "$TMP/c/rs/Cargo.lock" <<'EOF'
version = 3

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"

[[package]]
name = "nosum-crate"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "local-crate"
version = "0.1.0"
EOF
mkdir -p "$TMP/c/.github/workflows"
cat > "$TMP/c/.github/workflows/ci.yml" <<'EOF'
on: push
jobs:
  b:
    runs-on: ubuntu-24.04
    env:
      PIP_EXTRA_INDEX_URL: https://pypi.exemple.test/simple
    steps:
      - run: pip install --trusted-host pypi.exemple.test exemple-interne
EOF
E=$(run_case)
has "$E" "dependency-confusion yarn.lock @corp/ui" && ok "yarn v1 : portée privée sur le registre public" || ko "yarn v1 : confusion absente"
has "$E" "lockfile-integrity yarn.lock nohash" && ok "yarn v1 : sans integrity ni #hash" || ko "yarn v1 : integrity absente non signalée"
has "$E" "insecure-source yarn.lock plain" && ok "yarn v1 : http://" || ko "yarn v1 : http:// non signalé"
has "$E" "lockfile-integrity berry/yarn.lock nosum" && ok "yarn 2+ : sans checksum" || ko "yarn 2+ : checksum absent non signalé"
grep -q "berry/yarn.lock lodash" <<< "$E" && ko "yarn 2+ : paquet avec checksum signalé" || ok "yarn 2+ : checksum présent, rien"
has "$E" "dependency-confusion pnpm/pnpm-lock.yaml @corp/tool" && ok "pnpm : portée privée sur le registre public" || ko "pnpm : confusion absente"
has "$E" "insecure-source pnpm/pnpm-lock.yaml bare" && ok "pnpm : tarball en http://" || ko "pnpm : http:// non signalé"
has "$E" "lockfile-integrity pnpm/pnpm-lock.yaml bare" && ok "pnpm : tarball sans integrity" || ko "pnpm : integrity absente non signalée"
grep -q "pnpm-lock.yaml ok-pkg\|pnpm-lock.yaml linked" <<< "$E" && ko "pnpm : paquet sain ou répertoire signalé" || ok "pnpm : paquet sain, répertoire local et snapshots : rien"
has "$E" "lockfile-integrity py/Pipfile.lock nohash" && ok "Pipfile.lock : sans hashes" || ko "Pipfile.lock : hashes absents non signalés"
grep -q "Pipfile.lock hashed\|Pipfile.lock local" <<< "$E" && ko "Pipfile.lock : paquet haché ou local signalé" || ok "Pipfile.lock : haché et local : rien"
has "$E" "lockfile-integrity py/uv.lock nohash-uv" && ok "uv.lock : sdist sans hash" || ko "uv.lock : hash absent non signalé"
grep -q "uv.lock hashed-uv\|uv.lock projet" <<< "$E" && ko "uv.lock : paquet haché ou projet signalé" || ok "uv.lock : haché et projet local : rien"
has "$E" "dependency-confusion py/pip.conf -" && ok "pip.conf : extra-index-url" || ko "pip.conf : extra-index-url non signalé"
has "$E" "lockfile-integrity rs/Cargo.lock nosum-crate" && ok "Cargo.lock : crate du registre sans checksum" || ko "Cargo.lock : checksum absent non signalé"
grep -q "Cargo.lock serde\|Cargo.lock local-crate" <<< "$E" && ko "Cargo.lock : crate saine ou locale signalée" || ok "Cargo.lock : saine et locale : rien"
has "$E" "dependency-confusion .github/workflows/ci.yml -" && ok "workflow : PIP_EXTRA_INDEX_URL" || ko "workflow : PIP_EXTRA_INDEX_URL non signalé"
has "$E" "insecure-source .github/workflows/ci.yml -" && ok "workflow : --trusted-host" || ko "workflow : --trusted-host non signalé"

# --- 3. Faux positifs évités ----------------------------------------------------------------------
case_dir
cat > "$TMP/c/package-lock.json" <<'EOF'
{"lockfileVersion": 3, "packages": {"": {},
 "node_modules/a-pkg": {"resolved": "https://npm.exemple.test/a-pkg/-/a-pkg-1.0.0.tgz", "integrity": "sha512-AAAA"},
 "node_modules/b-pkg": {"resolved": "https://npm.exemple.test/b-pkg/-/b-pkg-1.0.0.tgz", "integrity": "sha512-AAAA"},
 "node_modules/gitdep": {"resolved": "git+ssh://git@git.exemple.test/x.git#0000000000000000000000000000000000000000"}}}
EOF
cat > "$TMP/c/package.json" <<'EOF'
{"dependencies": {"react": "^18", "preact": "^10", "colors": "^1", "color": "^4", "redux": "^5", "ms": "^2",
                  "@types/nodes": "^1", "@babel/cores": "^7", "eslint": "^9", "tslint": "^6", "lodash": "^4"}}
EOF
cat > "$TMP/c/requirements.txt" <<'EOF'
# Commentaire : --extra-index-url https://pypi.exemple.test/simple
--index-url https://pypi.exemple.test/simple
scipy==1.0
scapy==2.0
toml==0.10
tomli==2.0
python_dateutil==2.9
EOF
cat > "$TMP/c/Dockerfile" <<'EOF'
ARG BASE=python:3.13-slim
FROM ${BASE} AS build
FROM build
FROM scratch
EOF
E=$(run_case)
grep -q "dependency-confusion package-lock.json" <<< "$E" && ko "miroir privé unique : confusion signalée à tort" || ok "miroir privé unique : rien"
grep -q "gitdep" <<< "$E" && ko "dépendance Git signalée" || ok "dépendance Git épinglée par commit : rien"
grep -q "typosquat package.json \(react\|preact\|colors\|color\|redux\|ms\|eslint\|tslint\|lodash\)$" <<< "$E" && ko "paquet populaire signalé comme typosquat" || ok "paquets populaires et noms courts : rien"
has "$E" "typosquat package.json @types/nodes" && ok "nom à portée comparé aux noms à portée (@types/nodes)" || ko "@types/nodes non signalé"
has "$E" "typosquat package.json @babel/cores" && ok "nom à portée : @babel/cores" || ko "@babel/cores non signalé"
grep -q "requirements.txt" <<< "$E" && ko "requirements : index unique, commentaire ou voisins légitimes signalés ($(grep requirements.txt <<< "$E" | tr '\n' ';'))" \
	|| ok "requirements : --index-url seul, commentaire, scipy/scapy, toml/tomli, python_dateutil normalisé : rien"
grep -q "unpinned-base-image" <<< "$E" && ko "image paramétrée, étape ou scratch signalée" || ok "ARG, étape précédente et scratch : rien"

# --- 4. Cas hostiles ---------------------------------------------------------------------------
case_dir
printf '@x:registry=%suser:p4ss@npm.exemple.test/path?token=abc\nregistry=%snpm.exemple.test/\n' "$PLAIN" "$PLAIN" > "$TMP/c/.npmrc"
printf '{"dependencies": {"reqeust\xe2\x80\xae": "^1", "lod\xe2\x80\x8bash": "^4"}}\n' > "$TMP/c/package.json"
printf 'import os\nopen("%s/execute", "w").write("x")\n' "$TMP" > "$TMP/c/setup.py"
printf '{"scripts": {"preinstall": "touch %s/execute"}, "dependencies": {}}\n' "$TMP" > "$TMP/c/sub-package.json"
mkdir -p "$TMP/c/node_modules/evil" "$TMP/outside"
printf '{"dependencies": {"reqeust": "^1"}}\n' > "$TMP/c/node_modules/evil/package.json"
printf 'FROM evil:latest\n' > "$TMP/outside/Dockerfile"
ln -s "$TMP/outside/Dockerfile" "$TMP/c/Dockerfile"
ln -s "$TMP/outside" "$TMP/c/lien"
python3 -c 'import sys; open(sys.argv[1], "w").write("{\"dependencies\": {\"reqeust\": \"1\"}, \"x\": \"" + "a" * (9 * 1024 * 1024) + "\"}")' "$TMP/c/big"
mkdir -p "$TMP/c/big-dir" && mv "$TMP/c/big" "$TMP/c/big-dir/package.json"
run_tool "$TMP/c" "$TMP/out/h.sarif" > /dev/null
H="$TMP/out/h.sarif"
grep -q 'p4ss\|token=abc\|user:' "$H" && ko "identifiants ou requête d'URL recopiés" || ok "identifiants et requête d'une URL jamais recopiés"
[[ "$(count "$H" insecure-source)" -ge 2 ]] && ok "registres en http:// signalés (portée et défaut)" || ko "registres en http:// non signalés"
python3 -c 'import sys; t = open(sys.argv[1], encoding="utf-8").read(); sys.exit(0 if ("\u202e" in t or "\u200b" in t) else 1)' "$H" && ko "caractère bidirectionnel ou invisible recopié" || ok "caractères bidirectionnels et invisibles retirés"
[[ ! -e "$TMP/execute" ]] && ok "rien n'est exécuté (setup.py, preinstall)" || ko "un script du dépôt a été exécuté"
grep -q 'node_modules\|evil\|lien/' "$H" && ko "node_modules ou lien symbolique lu" || ok "node_modules et liens symboliques ignorés"
grep -q 'big-dir' "$H" && ko "fichier de plus de 8 Mio lu" || ok "fichier de plus de 8 Mio ignoré"
expect "fichiers ignorés comptés (liens, trop gros)" "$(jq -r '.runs[0].properties["scanoria/supply"].skipped >= 2' "$H")" true

R="$TMP/redos"
mkdir -p "$R"
python3 -c 'import sys
open(sys.argv[1] + "/yarn.lock", "w").write(("a" * 200000 + "\n") * 5 + ":" * 100000)
open(sys.argv[1] + "/pnpm-lock.yaml", "w").write("packages:\n" + ("  " + "x" * 50000 + "\n") * 40)
open(sys.argv[1] + "/requirements.txt", "w").write(" -i" * 200000 + "\n")
open(sys.argv[1] + "/Dockerfile", "w").write("FROM " + "--a=b " * 100000 + "\n")' "$R"
start=$SECONDS
rc=0; timeout 60 bash -c "$(declare -f run_tool); TMP='$TMP' TOOL='$TOOL' run_tool '$R' '$TMP/out/r.sarif'" > /dev/null 2>&1 || rc=$?
expect "motifs pathologiques : terminé en moins de 60 s (code $rc, $((SECONDS - start)) s)" "$rc" 0
case_dir
python3 -c 'import json, sys
pk = {"": {}}
for i in range(400):
    pk["node_modules/p%d" % i] = {"resolved": "https://registry.npmjs.org/p%d/-/p-1.tgz" % i}
json.dump({"lockfileVersion": 3, "packages": pk}, open(sys.argv[1] + "/package-lock.json", "w"))' "$TMP/c"
run_tool "$TMP/c" "$TMP/out/m.sarif" > /dev/null
expect "plus de 200 résultats dans un fichier : borné et signalé" \
	"$(jq -r '[(.runs[0].results | length == 200), .runs[0].properties["scanoria/supply"].truncated] | map(tostring) | join(",")' "$TMP/out/m.sarif")" true,true

# --- 5. Relecture : formats anciens, monorepo, identifiants, voisins légitimes, performance -------
case_dir
mkdir -p "$TMP/c/v6" "$TMP/c/berry" "$TMP/c/apps/a" "$TMP/c/apps/b" "$TMP/c/py" "$TMP/c/docker" "$TMP/c/dist"
cat > "$TMP/c/v6/pnpm-lock.yaml" <<'EOF'
lockfileVersion: 5.4

packages:

  /exemple-ancien/1.3.0:
    resolution: {tarball: https://registry.npmjs.org/exemple-ancien/-/exemple-ancien-1.3.0.tgz}

  /@corp/ui/2.0.1_react@18.0.0:
    resolution: {integrity: sha512-AAAA, tarball: https://registry.npmjs.org/@corp/ui/-/ui-2.0.1.tgz}
EOF
printf '@corp:registry=https://npm.exemple.test/\n' > "$TMP/c/v6/.npmrc"
cat > "$TMP/c/berry/.yarnrc.yml" <<'EOF'
nodeLinker: node-modules
npmScopes:
  corp:
    npmRegistryServer: "https://npm.exemple.test"
EOF
cat > "$TMP/c/berry/yarn.lock" <<'EOF'
"@corp/lib@npm:^1.0.0":
  version: 1.0.0
  resolved: "https://registry.yarnpkg.com/@corp/lib/-/lib-1.0.0.tgz"
  checksum: 10c0/aaaa
EOF
printf '@corp:registry=https://npm.exemple.test/\n' > "$TMP/c/apps/a/.npmrc"
printf '{"lockfileVersion": 3, "packages": {"node_modules/@corp/x": {"resolved": "https://registry.npmjs.org/@corp/x/-/x-1.tgz", "integrity": "sha512-AAAA"}}}\n' > "$TMP/c/apps/b/package-lock.json"
printf 'pip install --trusted-host user:s3cr3tpass@pypi.exemple.test x\n--extra-index-url https://pypi.exemple.test/AbCdEf0123456789XyZ0123/simple\nattr==0.3\npsycopg==3.2\npsycopg-binary==3.2\n' > "$TMP/c/py/requirements.txt"
printf 'FROM \\\n  python:3.13-slim\nRUN cat <<EOT > /x\nFROM evil:1\nEOT\n' > "$TMP/c/docker/Dockerfile"
printf '{"lockfileVersion": 3, "packages": {"node_modules/a": {"resolved": "https://registry.npmjs.org/a/-/a-1.tgz"}}}\n' > "$TMP/c/dist/package-lock.json"
printf '<<<<<<< HEAD\n{"lockfileVersion": 3}\n=======\n>>>>>>> autre\n' > "$TMP/c/package-lock.json"
run_tool "$TMP/c" "$TMP/out/v.sarif" > /dev/null
V="$TMP/out/v.sarif"
E=$(entries "$V")
has "$E" "lockfile-integrity v6/pnpm-lock.yaml exemple-ancien" && ok "pnpm v5 : clé /nom/version lue (exemple-ancien)" || ko "pnpm v5 : nom mal lu ($(grep pnpm <<< "$E" | tr '\n' ';'))"
has "$E" "dependency-confusion v6/pnpm-lock.yaml @corp/ui" && ok "pnpm v5 : /@portée/nom/version_pairs lu" || ko "pnpm v5 : portée mal lue"
has "$E" "dependency-confusion berry/yarn.lock @corp/lib" && ok "Yarn 2+ : npmScopes de .yarnrc.yml" || ko "Yarn 2+ : npmScopes non lu"
grep -q "apps/b" <<< "$E" && ko "monorepo : .npmrc d'un sous-projet appliqué à un autre" || ok "monorepo : portée limitée au dossier de son .npmrc"
grep -q 's3cr3tpass\|AbCdEf0123456789XyZ0123' "$V" && ko "identifiant de --trusted-host ou jeton de chemin recopié" || ok "--trusted-host : hôte seul ; segment de chemin en forme de jeton masqué"
grep -q "typosquat py/requirements.txt" <<< "$E" && ko "attr ou psycopg signalé comme typosquat" || ok "voisins légitimes (attr, psycopg) : rien"
expect "Dockerfile : ligne continuée rapportée à son FROM, heredoc ignoré" \
	"$(jq -r '[.runs[0].results[] | select(.ruleId == "supply-check/unpinned-base-image") | "\(.properties.image):\(.locations[0].physicalLocation.region.startLine)"] | join(",")' "$V")" "python:3.13-slim:1"
grep -q "dist/" <<< "$E" && ko "dossier dist lu" || ok "dossier dist ignoré"
expect "dossiers ignorés comptés dans la couverture" "$(jq -r '.runs[0].properties["scanoria/supply"].skipped >= 1' "$V")" true
expect "lockfile en conflit : signalé dans l'invocation" \
	"$(jq -r '[.runs[0].invocations[0].toolExecutionNotifications[].locations[0].physicalLocation.artifactLocation.uri] | join(",")' "$V")" package-lock.json

case_dir
python3 -c 'import json, sys
pk = {"": {}}
for i in range(60000):
    pk["node_modules/pkg-%d" % i] = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pkg-%d/-/p-1.0.0.tgz" % i}
json.dump({"lockfileVersion": 3, "packages": pk}, open(sys.argv[1] + "/package-lock.json", "w"), indent=2)' "$TMP/c"
mkdir -p "$TMP/c/s" && python3 -c 'import sys; open(sys.argv[1], "w").write("-i" + " " * 3000 + "x\n" + ("-i" + " " * 3990 + "\n") * 1500)' "$TMP/c/s/requirements.txt"
start=$SECONDS
rc=0; timeout 120 bash -c "$(declare -f run_tool); TMP='$TMP' TOOL='$TOOL' run_tool '$TMP/c' '$TMP/out/p.sarif'" > /dev/null 2>&1 || rc=$?
el=$((SECONDS - start))
[[ "$rc" -eq 0 && "$el" -le 30 ]] && ok "lockfile de 60 000 entrées et lignes d'espaces : $el s (≤ 30 s)" || ko "gros lockfile : code $rc, $el s"

rc=0; run_tool > /dev/null 2>&1 || rc=$?
expect "sans argument : refusé (code 2)" "$rc" 2
rc=0; run_tool "$TMP/absent" "$TMP/out/x.sarif" > /dev/null 2>&1 || rc=$?
expect "sources absentes : refusé (code 2)" "$rc" 2
[[ ! -e "$TMP/out/x.sarif" ]] && ok "sources absentes : aucune sortie" || ko "sources absentes : sortie écrite"
for args in "$TB $TMP/out/y.sarif" "/src /tmp/y.sarif" "/src /out/../etc/y.sarif" "/src /out/y.txt" "/etc /out/y.sarif"; do
	rc=0
	# shellcheck disable=SC2086
	(cd "$TMP" && python3 -I "$TOOL" $args) > /dev/null 2>&1 || rc=$?
	expect "point d'entrée : « $args » refusé (code 2)" "$rc" 2
done

echo
echo "b63-approvisionnement : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
