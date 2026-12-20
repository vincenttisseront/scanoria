#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b66 — veille 1.3.5 : signaux des registres (W9, pkgdates.py « signals ») et
# notes de version amont (W10, demande « upstream-releases »), sans root.
# Mode test (SCANORIA_TEST_ROOT) ; curl est le vrai, qui ne fait confiance
# qu'à une AC jetable ; registres, API GitHub et flux Atom sont servis par
# tests/lib/fakeregistry.py.
# Cas W9 : version retirée (npm, PyPI, crates.io, NuGet), dépréciée (npm,
# Packagist), éditeur npm changé (sauf publication de confiance), provenance
# perdue, projet PyPI archivé ou en quarantaine, dépôt GitHub archivé, débit
# GitHub épuisé, réponses de forme hostile, cache des signaux (7 jours) et des
# dépôts, schéma de la demande. Cas W10 : flux normal (HTML retiré, liens d'un
# autre dépôt et dates invalides ignorés), DOCTYPE, XML cassé, redirection,
# absent, dépôt hostile, hors ligne, schéma de la demande.
# Dépendances : bash, python3, curl, openssl, jq.

# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

for t in python3 curl openssl jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
TMP=$(mktemp -d)
SRV_PID=
cleanup() {
	if [[ -n "$SRV_PID" ]]; then kill "$SRV_PID" 2> /dev/null || true; fi
	rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}

T="$TMP/root"
STUBS="$TMP/stubs"
mkdir -p "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/run/scanoria" "$T/etc" "$STUBS"
chmod 0700 "$T/var/lib/scanoria/requests/incoming" "$T/var/lib/scanoria/requests/work"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"

openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b66" -addext "subjectAltName=IP:127.0.0.1" \
	-keyout "$TMP/srv.key" -out "$TMP/srv.pem" 2> /dev/null
CURL=$(command -v curl)
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	printf '%s\n' "\$*" >> "$TMP/curl.log"
	exec "$CURL" --cacert "$TMP/srv.pem" --noproxy 127.0.0.1 "\$@"
EOF
chmod 0755 "$STUBS/curl"

python3 "$ROOT/tests/lib/fakeregistry.py" serve "$TMP/srv.pem" "$TMP/srv.key" "$TMP/port" "$TMP/requests.log" &
SRV_PID=$!
for _ in $(seq 50); do [[ -s "$TMP/port" ]] && break; sleep 0.1; done
PORT=$(cat "$TMP/port")
export SCANORIA_TEST_PKGDATES_BASE="https://127.0.0.1:$PORT" SCANORIA_TEST_RELNOTES_BASE="https://127.0.0.1:$PORT/relnotes"

# signals PURL… : {dates, signals, stats} en JSON
signals() {
	python3 -I -B - "$PYLIB" "$@" <<-'EOF'
	import json, sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import pkgdates
	dates, signals, stats = pkgdates.lookup_all(sys.argv[2:], 120, True)
	print(json.dumps({"dates": dates, "signals": signals, "stats": stats}))
	EOF
}
sig() { jq -c --arg p "$1" ".signals[\$p]$2" <<< "$R"; }

# --- 1. Signaux par écosystème ---------------------------------------------------------------
R=$(signals "pkg:npm/retire@1.0.0" "pkg:npm/deprecie@1.0.0" "pkg:npm/repris@1.0.0" "pkg:npm/confiance@1.0.0" \
	"pkg:pypi/retire@1.0.0" "pkg:pypi/quarantaine@2.0.0" "pkg:pypi/bon@1.0.0" "pkg:cargo/retire@1.0.0" \
	"pkg:nuget/Retire@1.0.0" "pkg:composer/exemple/abandonne@1.0.0" "pkg:golang/github.com/Exemple/bon@v1.0.0" \
	"pkg:maven/org.exemple/bon@1.0.0" "pkg:pypi/instable@1.0.0")
expect "npm : version dépubliée = retirée" "$(sig pkg:npm/retire@1.0.0 .yanked)" '{"reason":"unpublished"}'
expect "npm : dépréciée, message nettoyé" "$(sig pkg:npm/deprecie@1.0.0 .deprecated.message)" '"utilisez autre-paquet"'
expect "npm : éditeur absent des versions précédentes" "$(sig pkg:npm/repris@1.0.0 .publisher_changed)" '{"from":"bob","to":"mallory"}'
expect "npm : provenance perdue" "$(sig pkg:npm/repris@1.0.0 .provenance_lost)" '{"previous":"0.9.1"}'
expect "npm : dépôt déclaré (git+https, .git, minuscules)" "$(sig pkg:npm/repris@1.0.0 .repo)" '"github.com/exemple/repris"'
expect "GitHub : dépôt archivé ajouté au signal" "$(sig pkg:npm/repris@1.0.0 .archived)" '{"source":"github"}'
expect "npm : publication de confiance (OIDC) jamais signalée" "$(sig pkg:npm/confiance@1.0.0 '| keys')" '["repo"]'
expect "npm : dépôt « github:propriétaire/nom »" "$(sig pkg:npm/confiance@1.0.0 .repo)" '"github.com/exemple/bon"'
expect "PyPI : version retirée avec motif" "$(sig pkg:pypi/retire@1.0.0 .yanked)" '{"reason":"faille corrigée en 1.0.1"}'
expect "PyPI : projet archivé (statut de l'index simple)" "$(sig pkg:pypi/retire@1.0.0 .archived)" '{"source":"pypi"}'
expect "PyPI : dépôt Source préféré à la page d'accueil" "$(sig pkg:pypi/retire@1.0.0 .repo)" '"github.com/exemple/retire"'
expect "PyPI : quarantaine signalée même sans réponse de version" "$(sig pkg:pypi/quarantaine@2.0.0 '')" '{"quarantined":{}}'
expect "PyPI : projet actif, aucun signal" "$(sig pkg:pypi/bon@1.0.0 '')" '{}'
expect "PyPI : index simple muet (503), date gardée" "$(jq -r '.dates["pkg:pypi/instable@1.0.0"]' <<< "$R")/$(sig pkg:pypi/instable@1.0.0 '')" '2026-11-21T09:00:00Z/{}'
expect "crates.io : version retirée" "$(sig pkg:cargo/retire@1.0.0 .yanked)" '{"reason":"build cassé"}'
expect "NuGet : version non listée" "$(sig pkg:nuget/Retire@1.0.0 .yanked)" '{"reason":"unlisted"}'
expect "Packagist : abandonné, remplaçant donné" "$(sig pkg:composer/exemple/abandonne@1.0.0 .deprecated)" '{"message":"abandoned","replacement":"exemple/nouveau"}'
expect "Go : dépôt tiré du chemin du module" "$(sig pkg:golang/github.com/Exemple/bon@v1.0.0 .repo)" '"github.com/exemple/bon"'
expect "Maven : aucun signal connu" "$(sig pkg:maven/org.exemple/bon@1.0.0 '')" '{}'
expect "dates toujours rendues" "$(jq -r '.dates["pkg:npm/repris@1.0.0"]' <<< "$R")" 2026-11-20T08:00:00Z
expect "statistiques : 8 versions signalées" "$(jq -r .stats.signals <<< "$R")" 8
expect "GitHub : un dépôt cherché une fois (bon partagé)" "$(grep -c '/github/repos/exemple/bon' "$TMP/requests.log" || true)" 1
if grep -q -- '--max-redirs 0' "$TMP/curl.log" && ! grep -q -- '--location' "$TMP/curl.log"; then ok "curl : aucune redirection suivie"; else ko "curl : redirections permises"; fi
if grep -q 'Accept: application/vnd.pypi.simple.v1+json' "$TMP/curl.log"; then ok "PyPI : index simple en JSON"; else ko "PyPI : en-tête Accept absent"; fi

# --- 2. Formes hostiles, débit GitHub, cache -------------------------------------------------
R=$(signals "pkg:npm/hostile@1.0.0" "pkg:npm/bizarre@1.0.0" "pkg:npm/inconnu@1.0.0" "pkg:npm/limite@1.0.0" "pkg:deb/debian/bash@5")
expect "forme hostile : aucun signal, aucune erreur" "$(sig pkg:npm/hostile@1.0.0 '')" '{}'
expect "forme hostile (versions en texte) : aucun signal" "$(sig pkg:npm/bizarre@1.0.0 '')" '{}'
expect "paquet absent : signaux inconnus (null)" "$(sig pkg:npm/inconnu@1.0.0 '')" null
expect "purl non pris en charge : null" "$(sig pkg:deb/debian/bash@5 '')" null
expect "débit GitHub épuisé : signalé, dépôt inconnu" "$(jq -r .stats.repos_limited <<< "$R")/$(sig pkg:npm/limite@1.0.0 .archived)" true/null
: > "$TMP/requests.log"
R=$(signals "pkg:npm/repris@1.0.0" "pkg:pypi/retire@1.0.0")
expect "cache : signaux et dépôts servis sans requête" "$(wc -l < "$TMP/requests.log" | tr -d ' ')/$(jq -r .stats.cached <<< "$R")" 0/2
expect "cache : dépôt archivé gardé" "$(sig pkg:npm/repris@1.0.0 .archived.source)" '"github"'
# Signaux de plus de 7 jours : la version est relue (sa date reste celle du cache).
python3 -I -B - "$PYLIB" <<-'EOF'
import json, sys
sys.path.insert(0, sys.argv[1])
from scanoria import pkgdates
p = pkgdates._cache_path("pkg:npm/repris@1.0.0")
o = json.load(open(p)); o["signals_at"] -= 8 * 86400; json.dump(o, open(p, "w"))
EOF
: > "$TMP/requests.log"
R=$(signals "pkg:npm/repris@1.0.0")
expect "cache : signaux échus relus, dépôt encore en cache" "$(grep -c '/npm/repris' "$TMP/requests.log" || true)/$(grep -c '/github/' "$TMP/requests.log" || true)" 1/0
# Cache piégé : signaux inconnus et dépôt mal formé ignorés.
python3 -I -B - "$PYLIB" <<-'EOF'
import json, sys
sys.path.insert(0, sys.argv[1])
from scanoria import pkgdates
p = pkgdates._cache_path("pkg:npm/repris@1.0.0")
o = json.load(open(p)); o["signals"] = {"yanked": {"reason": ["x"]}, "evil": {"a": "b"}}; o["repo"] = "evil.test/x/y"
json.dump(o, open(p, "w"))
EOF
R=$(signals "pkg:npm/repris@1.0.0")
expect "cache piégé : clés inconnues et dépôt étranger retirés" "$(sig pkg:npm/repris@1.0.0 '')" '{"yanked":{}}'
# Sans « signals », la demande reste celle de H5.
R=$(python3 -I -B -c 'import json,sys; sys.path.insert(0, sys.argv[1]); from scanoria import pkgdates; print(json.dumps(pkgdates.lookup(["pkg:npm/neuf@1.0.0"], 30)))' "$PYLIB")
expect "sans signals : sortie de H5 inchangée" "$(jq -r 'length' <<< "$R")" 2

# --- 3. Notes de version amont (W10) ---------------------------------------------------------
notes() {
	python3 -I -B - "$PYLIB" "$@" <<-'EOF'
	import json, sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import relnotes
	repos, stats = relnotes.read_repos(sys.argv[2:], 120)
	print(json.dumps({"repos": repos, "stats": stats}))
	EOF
}
R=$(notes exemple/repris exemple/doctype exemple/casse exemple/redirige exemple/absent exemple/rss "../etc" "exemple/a b" exemple/utf16)
expect "flux : deux releases retenues (autre dépôt et date invalide ignorés)" "$(jq -c '[.repos["exemple/repris"].entries[].tag]' <<< "$R")" '["v1.1.0","v1.0.1"]'
expect "flux : texte sans HTML ni script, entités décodées" "$(jq -r '.repos["exemple/repris"].entries[0].text' <<< "$R")" 'Security Fix a prototype pollution (CVE-2026-0001) & XSS'
expect "flux : titre replié" "$(jq -r '.repos["exemple/repris"].entries[0].title' <<< "$R")" 'v1.1.0 : correctif'
expect "flux : lien reconstruit vers la release" "$(jq -r '.repos["exemple/repris"].entries[0].url' <<< "$R")" 'https://github.com/exemple/repris/releases/tag/v1.1.0'
expect "flux : date normalisée" "$(jq -r '.repos["exemple/repris"].entries[0].published_at' <<< "$R")" 2026-12-01T10:00:00Z
expect "DOCTYPE et entité : refusé" "$(jq -r '.repos["exemple/doctype"].status' <<< "$R")" invalid
expect "XML cassé : refusé" "$(jq -r '.repos["exemple/casse"].status' <<< "$R")" invalid
expect "redirection jamais suivie (dépôt renommé : absent)" "$(jq -r '.repos["exemple/redirige"].status' <<< "$R")/$(grep -c '192.0.2.1/x.atom' "$TMP/requests.log" || true)" absent/0
expect "UTF-16 (déclaration cachée) : refusé" "$(jq -r '.repos["exemple/utf16"].status' <<< "$R")" invalid
expect "flux absent (404)" "$(jq -r '.repos["exemple/absent"].status' <<< "$R")" absent
expect "autre format que Atom : refusé" "$(jq -r '.repos["exemple/rss"].status' <<< "$R")" invalid
expect "dépôt hostile : refusé sans requête" "$(jq -r '.repos["../etc"].status' <<< "$R")/$(grep -c 'etc' "$TMP/requests.log" || true)" invalid/0
expect "statistiques" "$(jq -c '.stats | [.read, .absent, .invalid, .entries]' <<< "$R")" '[1,2,6,2]'

# --- 4. Demandes au helper : schémas et résultat ---------------------------------------------
hx() {
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
}
hx package-dates '{"purls": ["pkg:npm/deprecie@1.0.0"], "signals": true}'
expect "helper : package-dates avec signals" "$(jq -r .code <<< "$R")/$(jq -c '.output.signals["pkg:npm/deprecie@1.0.0"].deprecated' <<< "$R")" 'OK/{"message":"utilisez autre-paquet"}'
hx package-dates '{"purls": ["pkg:npm/deprecie@1.0.0"], "signals": "oui"}'
expect "helper : signals non booléen refusé" "$(jq -r .code <<< "$R")" E_SCHEMA
hx upstream-releases '{"repos": ["exemple/repris"]}'
expect "helper : upstream-releases" "$(jq -r .code <<< "$R")/$(jq -r '.output.repos["exemple/repris"].entries | length' <<< "$R")" OK/2
for bad in '{}' '{"repos": []}' '{"repos": ["../etc/passwd"]}' '{"repos": ["exemple/a b"]}' '{"repos": ["github.com/exemple/x"]}' \
	'{"repos": ["exemple/x", "exemple/x"]}' '{"repos": ["exemple/x"], "url": "https://exemple.test"}'; do
	hx upstream-releases "$bad"
	expect "helper : demande upstream-releases hostile refusée $(cut -c1-40 <<< "$bad")" "$(jq -r .code <<< "$R")" E_SCHEMA
done
big=$(python3 -c 'import json; print(json.dumps({"repos": ["exemple/r%d" % i for i in range(301)]}))')
hx upstream-releases "$big"
expect "helper : plus de 300 dépôts refusés" "$(jq -r .code <<< "$R")" E_SCHEMA

# --- 5. Sans réseau --------------------------------------------------------------------------
kill "$SRV_PID"; wait "$SRV_PID" 2> /dev/null || true; SRV_PID=
R=$(notes exemple/un exemple/deux exemple/trois exemple/quatre)
expect "hors ligne : dépôts à reprendre, signalé" "$(jq -c '[.stats.unfinished, .stats.offline]' <<< "$R")" '[4,true]'
R=$(signals "pkg:npm/neuf1@1.0.0" "pkg:npm/neuf2@1.0.0" "pkg:npm/neuf3@1.0.0" "pkg:npm/neuf4@1.0.0")
expect "hors ligne : signaux inconnus, jamais mis en cache" "$(jq -c '[.signals[]] | unique' <<< "$R")/$(python3 -I -B -c 'import os,sys; sys.path.insert(0, sys.argv[1]); from scanoria import pkgdates; print(os.path.exists(pkgdates._cache_path("pkg:npm/neuf1@1.0.0")))' "$PYLIB")" '[null]/False'

echo
echo "b66 : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
