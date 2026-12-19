#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b67 — 1.3.8 : paquets obsolètes, dernière version stable de chaque paquet
# (pkgdates.py, paramètre « latest » de la demande package-dates), sans root.
# Mode test (SCANORIA_TEST_ROOT) ; curl est le vrai, qui ne fait confiance
# qu'à une AC jetable ; les registres sont servis par tests/lib/fakeregistry.py.
# Cas : dernière version lue dans la réponse déjà reçue (npm, RubyGems,
# Packagist) ou par une requête de plus (PyPI, crates.io, Go, Maven, NuGet),
# préversions et pseudo-versions jamais retenues, un paquet cherché une fois,
# cache d'un jour, schéma de la demande, hors ligne.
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

openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b67" -addext "subjectAltName=IP:127.0.0.1" \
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
export SCANORIA_TEST_PKGDATES_BASE="https://127.0.0.1:$PORT"

# latest N PURL… : sortie de act_package_dates en JSON
latest() {
	python3 -I -B - "$PYLIB" "$@" <<-'EOF'
	import json, sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import pkgdates
	class C:
	    params = {"purls": sys.argv[3:], "signals": True, "latest": int(sys.argv[2])}
	    def left(self):
	        return 600
	print(json.dumps(pkgdates.act_package_dates(C())))
	EOF
}
lv() { jq -c --arg p "$1" ".latest[\$p]$2" <<< "$R"; }

# --- 1. Par écosystème -----------------------------------------------------------------------
R=$(latest 12 "pkg:npm/bon@1.0.0" "pkg:npm/avance@1.0.0" "pkg:pypi/bon@1.0.0" "pkg:cargo/bon@1.0.0" \
	"pkg:golang/github.com/Exemple/bon@v1.0.0" "pkg:golang/github.com/Exemple/pseudo@v0.0.0-20261101000000-abcdef012345" \
	"pkg:maven/org.exemple/bon@1.0.0" "pkg:gem/bon@1.0.0" "pkg:nuget/Bon@1.0.0" "pkg:composer/exemple/bon@1.0.0" \
	"pkg:npm/bon@2.0.0" "pkg:npm/repli@1.0.0" "pkg:npm/repris@1.0.0")
expect "npm : dist-tags.latest et sa date" "$(lv pkg:npm/bon@1.0.0 '')" '{"version":"2.0.0","published":"2026-11-23T10:00:00Z"}'
expect "npm : préversion en latest jamais retenue" "$(lv pkg:npm/avance@1.0.0 '')" null
expect "npm : latest en préversion, repli sur la plus haute stable (2.10 > 2.9)" "$(lv pkg:npm/repli@1.0.0 '')" '{"version":"2.10.0","published":"2026-11-30T00:00:00Z"}'
expect "PyPI : info.version du projet" "$(lv pkg:pypi/bon@1.0.0 '')" '{"version":"1.4.0","published":"2026-12-03T09:00:00Z"}'
expect "crates.io : max_stable_version (préversion plus récente ignorée)" "$(lv pkg:cargo/bon@1.0.0 '')" '{"version":"1.2.0","published":"2026-12-04T00:00:00Z"}'
expect "Go : @latest" "$(lv pkg:golang/github.com/Exemple/bon@v1.0.0 .version)" '"v1.3.0"'
expect "Go : pseudo-version jamais retenue" "$(lv pkg:golang/github.com/Exemple/pseudo@v0.0.0-20261101000000-abcdef012345 '')" null
expect "Maven : latestVersion" "$(lv pkg:maven/org.exemple/bon@1.0.0 '')" '{"version":"3.1.0","published":"2025-12-04T08:00:00Z"}'
expect "RubyGems : plus récente stable de la plateforme ruby" "$(lv pkg:gem/bon@1.0.0 .version)" '"1.0.1"'
expect "NuGet : dernière version sans suffixe, sans date" "$(lv pkg:nuget/Bon@1.0.0 '')" '{"version":"1.5.0","published":null}'
expect "Packagist : plus récente stable, « v » retiré" "$(lv pkg:composer/exemple/bon@1.0.0 .version)" '"1.2.0"'
expect "seuls les N premiers purl" "$(jq -c '.latest | has("pkg:npm/repris@1.0.0")' <<< "$R")" false
expect "npm : deux versions du même paquet, aucune requête de plus" "$(grep -c '^/npm/bon$' "$TMP/requests.log" || true)" 2
expect "PyPI : une requête de plus par paquet" "$(grep -c '^/pypi/pypi/bon/json$' "$TMP/requests.log" || true)" 1
expect "dates et signaux toujours rendus" "$(jq -r '.dates["pkg:pypi/bon@1.0.0"]' <<< "$R")/$(jq -r '.signals | length' <<< "$R")" '2026-11-21T09:00:00Z/13'

# --- 2. Cache --------------------------------------------------------------------------------
: > "$TMP/requests.log"
R=$(latest 2 "pkg:pypi/bon@1.0.0" "pkg:cargo/bon@1.0.0")
expect "cache : aucune requête, même résultat" "$(wc -l < "$TMP/requests.log" | tr -d ' ')/$(lv pkg:pypi/bon@1.0.0 .version)" '0/"1.4.0"'
python3 -I -B - "$PYLIB" <<-'EOF'
import json, sys
sys.path.insert(0, sys.argv[1])
from scanoria import pkgdates
p = pkgdates._aux_path(pkgdates._latest_key("pypi", ["bon"]))
o = json.load(open(p)); o["latest"] = {"version": "<script>", "published": "hier"}; json.dump(o, open(p, "w"))
p = pkgdates._aux_path(pkgdates._latest_key("cargo", ["bon"]))
o = json.load(open(p)); o["checked_at"] -= 2 * 86400; json.dump(o, open(p, "w"))
EOF
: > "$TMP/requests.log"
R=$(latest 2 "pkg:pypi/bon@1.0.0" "pkg:cargo/bon@1.0.0")
expect "cache piégé ou échu : relu" "$(grep -c -E '^/(pypi/pypi/bon/json|cargo/api/v1/crates/bon)$' "$TMP/requests.log" || true)/$(lv pkg:pypi/bon@1.0.0 .version)" '2/"1.4.0"'

# --- 3. Demande au helper : schéma -----------------------------------------------------------
hx() {
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
}
hx package-dates '{"purls": ["pkg:npm/bon@1.0.0"], "signals": true, "latest": 1}'
expect "helper : package-dates avec latest" "$(jq -r .code <<< "$R")/$(jq -c '.output.latest["pkg:npm/bon@1.0.0"].version' <<< "$R")" 'OK/"2.0.0"'
hx package-dates '{"purls": ["pkg:npm/bon@1.0.0"], "signals": true}'
expect "helper : sans latest, aucune sortie latest" "$(jq -r .code <<< "$R")/$(jq -c '.output | has("latest")' <<< "$R")" OK/false
for bad in '"oui"' '-1' '2001' '1.5' '["pkg:npm/bon@1.0.0"]'; do
	hx package-dates "{\"purls\": [\"pkg:npm/bon@1.0.0\"], \"signals\": true, \"latest\": $bad}"
	expect "helper : latest $bad refusé" "$(jq -r .code <<< "$R")" E_SCHEMA
done

# --- 4. Sans réseau --------------------------------------------------------------------------
kill "$SRV_PID"; wait "$SRV_PID" 2> /dev/null || true; SRV_PID=
R=$(latest 4 "pkg:pypi/neuf1@1.0.0" "pkg:pypi/neuf2@1.0.0" "pkg:pypi/neuf3@1.0.0" "pkg:pypi/neuf4@1.0.0")
expect "hors ligne : dernières versions inconnues, signalé" "$(jq -c '[.latest[]] | unique' <<< "$R")/$(jq -r .stats.offline <<< "$R")" '[null]/true'
expect "hors ligne : rien en cache" "$(python3 -I -B -c 'import os,sys; sys.path.insert(0, sys.argv[1]); from scanoria import pkgdates; print(os.path.exists(pkgdates._aux_path(pkgdates._latest_key("pypi", ["neuf1"]))))' "$PYLIB")" False

echo
echo "b67 : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
