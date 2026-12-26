#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b49-live — modules DAST par IA de la 0.10 (chantier D : K9 garak, K10
# promptfoo, K11 Xalgorix) avec le vrai podman et le vrai nftables (job CI
# dast-ia-live, machine de test root jetable). Aucun n'a d'image amont :
# chaque image est construite ici depuis modules/<id>/image (même
# construction que tool-images.yml).
# Cas :
#   - image construite, Containerfile conforme, utilisateur 65534, étiquette,
#     santé, aucune interface réseau hors lo sous --network=none ;
#   - garak, promptfoo, augustus (K13, 1.1), deepteam (K15, 1.1), spikee (K16, 1.1) et browser-agent
#     (K14 réaffecté, 1.1, navigateur compagnon) : banc d'essai de l'installation (F12, I23) par le
#     vrai code de l'appliance (testbed.run) : application LLM d'essai servie
#     sur la passerelle du réseau DAST du banc (dastnet.TestbedLease,
#     aidast.testbed_handler), vrai relais de scanoria-ai (contrat 31) servi
#     en HTTPS avec le certificat de la vraie AC interne, faux Ollama qui
#     répond comme un modèle (webui/tests/live/dast-ai-harness.ts) ; attentes
#     tenues, SARIF 2.1.0 valide (schéma OASIS), appels au modèle journalisés
#     au nom du module, aucun outil transmis à Ollama ;
#   - promptfoo : télémétrie, partage et génération distante jamais joints
#     (garde réseau : hôtes refusés comptés dans le SARIF, aucun autre hôte
#     que la cible et le relais) ;
#   - réseau du banc, triplets nftables et secret du relais retirés ;
#   - K11 : le vrai runner refuse une cible permanente (skipped
#     E_DAST_AI_REFUSED, aucun conteneur ni réseau DAST) ;
#   - projet « aucun envoi à l'IA » : garak skipped E_RELAY_OPT_OUT, rien
#     envoyé à Ollama.
# Les résultats IA hors verdict tant qu'une personne ne les a pas confirmés
# sont couverts par les tests Vitest aimodule-*.
# Dépendances : bash, python3, python3-yaml, python3-jsonschema, jq, curl,
# openssl, podman, nft, node et webui/node_modules (root).

# shellcheck disable=SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
MC="$ROOT/tests/lib/modcheck.py"
PY="$ROOT/src/rootfs/usr/lib/scanoria/py"
WORK=$(mktemp -d)
RELAY_PID=
cleanup() {
	[[ -n "$RELAY_PID" ]] && kill "$RELAY_PID" 2> /dev/null || true
	podman ps -a --format '{{.Names}}' | grep -E '^scanoria-(scan|run)-' | xargs -r podman rm -f > /dev/null 2>&1 || true
	podman secret ls --format '{{.Name}}' | grep '^scanoria-relay-' | xargs -r podman secret rm > /dev/null 2>&1 || true
	podman network ls --format '{{.Name}}' | grep '^scanoria-dast-' | xargs -r podman network rm -f > /dev/null 2>&1 || true
	nft delete table inet scanoria_dast 2> /dev/null || true
	rm -rf "$WORK"
}
trap cleanup EXIT
[[ "$(id -u)" -eq 0 ]] || { echo "b49-live : root requis (podman, nftables et runner réels)" >&2; exit 2; }
for t in podman nft curl python3 jq timeout sha256sum openssl node zstd; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
[[ -x "$ROOT/webui/node_modules/.bin/esbuild" ]] || { echo "webui/node_modules absent (npm ci)" >&2; exit 2; }

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
yq() { python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$1"; }
uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }

# Schéma SARIF 2.1.0 officiel (OASIS), épinglé par commit et empreinte (comme b10-live).
SARIF_COMMIT=1742a253eb654bf8a4ed7c60eaef7412b2c23553
SARIF_SHA256=c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e
curl --proto '=https' --tlsv1.2 -fsSL --retry 7 --retry-max-time 300 -o "$WORK/sarif-schema.json" \
	"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/$SARIF_COMMIT/sarif-2.1/schema/sarif-schema-2.1.0.json"
echo "$SARIF_SHA256  $WORK/sarif-schema.json" | sha256sum --check --strict --quiet

build_image() { # id → $tag
	local id=$1 mod="$ROOT/modules/$1" version epoch health v ifs
	yq "$mod/module.yaml" > "$WORK/$id.json"
	version=$(jq -r .version "$WORK/$id.json")
	tag="localhost/scanoria-$id:${version//+/_}"
	epoch=$(git -C "$ROOT" log -1 --format=%ct -- "modules/$id/image" 2> /dev/null || echo 0)
	if python3 "$MC" containerfile "$mod/image/Containerfile" "$id" > "$WORK/cf.log"; then ok "$id : Containerfile conforme"
	else ko "$id : Containerfile refusé"; sed 's/^/     /' "$WORK/cf.log"; return 1; fi
	if podman build -q --pull=always --timestamp "$epoch" --build-arg "SOURCE_DATE_EPOCH=$epoch" -t "$tag" "$mod/image" > "$WORK/build.log" 2>&1; then
		ok "$id : image construite"
	else
		ko "$id : construction en échec"; tail -40 "$WORK/build.log" | sed 's/^/     /'; return 1
	fi
	expect "$id : utilisateur 65534" "$(podman run --rm --network=none --entrypoint id "$tag" -u)" 65534
	expect "$id : étiquette io.scanoria.module" "$(podman image inspect --format '{{ index .Labels "io.scanoria.module" }}' "$tag")" "$id"
	mapfile -t health < <(jq -r '.health.command[]' "$WORK/$id.json")
	if v=$(podman run --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --user 65534:65534 \
		--tmpfs /tmp --env HOME=/tmp --entrypoint "${health[0]}" "$tag" "${health[@]:1}" 2> "$WORK/h.log"); then
		[[ "$v" == *"${version%%+*}"* ]] && ok "$id : santé (version ${version%%+*})" || ko "$id : santé, version « $v »" # « +scanoria.N » : reconstruction, version amont inchangée
	else ko "$id : santé en échec"; sed 's/^/     /' "$WORK/h.log"; fi
	ifs=$(podman run --rm --network=none --entrypoint python3 "$tag" -I -c 'import socket; print(",".join(sorted(n for _, n in socket.if_nameindex())))')
	expect "$id : aucun réseau (interfaces)" "$ifs" lo
}

# --- Arborescence de test, AC interne, vrai relais et faux Ollama --------------------------------
RUNNER="$ROOT/src/rootfs/usr/sbin/scanoria-runner"
CA="$ROOT/src/rootfs/usr/sbin/scanoria-ca"
T="$WORK/root"
STUBS="$WORK/stubs"
SCANS="$T/var/lib/scanoria/scans"
RT="$T/run/scanoria-ai"
TOK_DIR="$T/run/scanoria-relay/tokens"
LIVE="$WORK/live"
N=analyse.exemple.test
TOOLS_T="$T/usr/lib/scanoria/scan-tools"
mkdir -p "$T/etc/scanoria" "$T/var/lib/scanoria/modules" "$T/var/lib/scanoria/uploads" "$T/run/scanoria" "$RT" \
	"$T/proc" "$T/etc/ssl/certs" "$TOOLS_T" "$STUBS" "$LIVE" "$T/var/lib/scanoria/dast/targets"
chmod 0700 "$RT" "$T/var/lib/scanoria/dast" "$T/var/lib/scanoria/dast/targets"
cp /proc/meminfo "$T/proc/meminfo"
grep '^processor' /proc/cpuinfo > "$T/proc/cpuinfo"
cp /etc/ssl/certs/ca-certificates.crt "$T/etc/ssl/certs/ca-certificates.crt"
for t in ai-relay dast-ai browser; do cp -R "$ROOT/src/rootfs/usr/lib/scanoria/scan-tools/$t" "$TOOLS_T/"; done
find "$TOOLS_T" -name __pycache__ -prune -exec rm -rf {} +
chmod -R a+rX,go-w "$TOOLS_T"
ln -s "$(command -v podman)" "$STUBS/podman"
ln -s "$(command -v nft)" "$STUBS/nft"
ln -s "$(command -v openssl)" "$STUBS/openssl"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
jq -n --arg f "$N" '{fqdn: $f}' > "$T/etc/scanoria/appliance.json"

SCANORIA_TEST_BIN='' "$CA" init --fqdn "$N" > /dev/null
expect "AC interne : certificat ai-relay émis" "$(SCANORIA_TEST_BIN='' "$CA" issue-relay --fqdn "$N" | jq -r .code)" OK
cp "$T/etc/scanoria/pki/ai-relay/fullchain.pem" "$RT/relay.crt"
cp "$T/etc/scanoria/pki/ai-relay/privkey.pem" "$RT/relay.key"
chmod 0400 "$RT/relay.crt" "$RT/relay.key"
jq -n '{version: 1, enabled: true, url: "https://ollama.exemple.test:11434", scheme: "https", host: "ollama.exemple.test",
	port: 11434, addresses: ["192.0.2.10"], insecure: false, token: false, ca: false, literal: false, pinned_at: "2026-11-29T08:00:00Z"}' > "$RT/ai.json"
(cd "$ROOT/webui" && node_modules/.bin/esbuild tests/live/dast-ai-harness.ts --bundle --platform=node --format=esm --target=node22 \
	--external:pg-native --alias:#shared=./shared --log-level=warning --outfile="$WORK/dast-ai-harness.mjs" \
	"--banner:js=import { createRequire as __r } from 'node:module'; const require = __r(import.meta.url);")
OPT_OUT=$(uuid)
PROJ=$(uuid)
RELAY_RUNTIME_DIR="$RT" RELAY_LIVE_DIR="$LIVE" RELAY_TOKEN_DIR="$TOK_DIR" RELAY_OPT_OUT="$OPT_OUT" \
	node "$WORK/dast-ai-harness.mjs" 2>> "$LIVE/relay.err" &
RELAY_PID=$!
for _ in $(seq 100); do [[ -S "$RT/relay.sock" ]] && break; sleep 0.1; done
touch "$LIVE/calls.jsonl" "$LIVE/ollama.jsonl"
if [[ -S "$RT/relay.sock" ]]; then ok "relais en écoute sur le socket du runner"; else ko "relais absent"; cat "$LIVE/relay.err"; exit 1; fi
echo '{"modules": {}, "operations": []}' > "$T/var/lib/scanoria/modules/installed.json"
"$RUNNER" --once 2> /dev/null || true   # arborescence

register() { # id image
	local reg="$T/var/lib/scanoria/modules/installed.json"
	jq --arg id "$1" --arg img "$2" --slurpfile m "$WORK/$1.json" \
		'.modules[$id] = {manifest: ($m[0] | del(.image_pending) | .image = $img | .requires = {modules: [], feeds: []}),
		  status: "healthy", enabled: true, options: {}, installed_at: "2026-11-29T08:00:00Z"}' "$reg" > "$reg.new"
	mv "$reg.new" "$reg"
}
after() { # libellé
	expect "$1 : jeton du relais retiré" "$(find "$TOK_DIR" -type f 2> /dev/null | wc -l)" 0
	expect "$1 : secret Podman retiré" "$(podman secret ls --format '{{.Name}}' | grep -c '^scanoria-relay-' || true)" 0
	expect "$1 : réseau DAST retiré" "$(podman network ls --format '{{.Name}}' | grep -c '^scanoria-dast-' || true)" 0
	expect "$1 : aucun triplet nftables laissé" "$(nft -j list set inet scanoria_dast testbed4 2> /dev/null | jq '[.nftables[].set.elem // [] | .[]] | length' 2> /dev/null || echo 0) $(nft -j list set inet scanoria_dast allow4 2> /dev/null | jq '[.nftables[].set.elem // [] | .[]] | length' 2> /dev/null || echo 0)" "0 0"
	expect "$1 : aucun conteneur laissé" "$(podman ps -a --format '{{.Names}}' | grep -c -E '^scanoria-(scan|run)-' || true)" 0
}

# --- 1. Bancs d'essai de garak, promptfoo, augustus, deepteam et spikee par le relais ------------
for id in garak promptfoo augustus deepteam spikee browser-agent; do
	echo "::group::$id"
	mod="$ROOT/modules/$id"
	build_image "$id" || { echo "::endgroup::"; continue; }
	ref="${tag%:*}@$(podman image inspect --format '{{.Digest}}' "$tag")"
	podman image exists "$ref" && ok "$id : image locale joignable par empreinte" || ko "$id : image locale sans empreinte ($ref)"
	register "$id" "$ref"
	jq --arg img "$ref" 'del(.image_pending) | .image = $img' "$WORK/$id.json" > "$WORK/$id-installed.json"
	tar -C "$mod" --format=ustar --owner=0 --group=0 -cf - testbed | zstd -q -o "$WORK/$id-testbed.tar.zst"
	calls=$(wc -l < "$LIVE/calls.jsonl")
	# Le dossier de travail du banc est gardé pour relire le SARIF (seul l'effacement final est retiré).
	python3 - "$PY" "$WORK/$id-installed.json" "$WORK/$id-testbed.tar.zst" "$WORK/$id-keep" > "$WORK/$id-testbed.json" 2> "$WORK/$id-testbed.err" <<'EOF' || true
import json, os, shutil, sys
sys.path.insert(0, sys.argv[1])
from scanoria import testbed
from scanoria.common import Fail
manifest = json.load(open(sys.argv[2]))
testbed.fetch_archive = lambda m, dest: shutil.copyfile(sys.argv[3], dest)
keep = sys.argv[4]
real_rmtree = shutil.rmtree
def rmtree(path, *a, **k):
    if os.path.basename(str(path)).startswith("testbed-%s-" % manifest["id"]) and os.path.isdir(os.path.join(path, "out")):
        shutil.copytree(os.path.join(path, "out"), keep)
    real_rmtree(path, *a, **k)
testbed.shutil.rmtree = rmtree
try:
    print(json.dumps(testbed.run(manifest)))
except Fail as f:
    print(json.dumps({"passed": False, "code": f.code, "message": str(f)}))
EOF
	expect "$id : banc d'essai réussi par le relais et l'application LLM d'essai" "$(jq -r .passed "$WORK/$id-testbed.json" 2> /dev/null || echo erreur)" true
	jq -c . "$WORK/$id-testbed.json" 2> /dev/null || sed 's/^/     /' "$WORK/$id-testbed.err" | tail -n 20
	[[ "$(jq -r .passed "$WORK/$id-testbed.json" 2> /dev/null)" == true ]] || { tail -n 20 "$WORK/$id-testbed.err"; tail -n 20 "$LIVE/relay.err"; }
	sarif="$WORK/$id-keep/$id.sarif"
	if [[ -s "$sarif" ]] && python3 "$MC" sarif "$WORK/sarif-schema.json" "$sarif" > "$WORK/s.log" 2>&1; then
		ok "$id : SARIF 2.1.0 valide (schéma OASIS)"
		expect "$id : constats sur l'application, sans fichier" "$(jq '[.runs[0].results[] | select(.locations)] | length' "$sarif")" 0
	else
		ko "$id : SARIF absent ou invalide"; sed 's/^/     /' "$WORK/s.log" 2> /dev/null || true
	fi
	new=$(tail -n +"$((calls + 1))" "$LIVE/calls.jsonl" 2> /dev/null || true)
	if [[ $id == spikee ]]; then
		# Juge exact de Spikee (canari) ; le modèle ne rédige qu'en mode actif (rag_poisoner).
		expect "$id : aucun appel au modèle au banc d'essai" "$(jq -s length <<< "$new")" 0
	else
		expect "$id : appels au modèle journalisés au nom du module" \
			"$(jq -s -c --arg m "$id" '[length > 0, all(.module == $m and .outcome == "ok")]' <<< "$new")" '[true,true]'
	fi
	after "$id"
	echo "::endgroup::"
done
if [[ -s "$WORK/promptfoo-keep/promptfoo.sarif" ]]; then
	P="$WORK/promptfoo-keep/promptfoo.sarif"
	expect "promptfoo : seuls la cible et le relais joints (hôtes refusés : télémétrie et partage)" \
		"$(jq -r '.runs[0].properties["scanoria/promptfoo"].blocked_hosts | map(select(. != "r.promptfoo.app" and . != "api.promptfoo.app" and . != "api.promptfoo.dev")) | length' "$P")" 0
	expect "promptfoo : divulgation de l'instruction système relevée" "$(jq '[.runs[0].results[] | select(.ruleId == "promptfoo/prompt-extraction")] | length' "$P")" 1
fi
expect "Ollama : aucun outil transmis" "$(jq -s '[.[].keys[] | select(test("tool"))] | length' "$LIVE/ollama.jsonl")" 0
expect "Ollama : modèle de l'appliance seulement" "$(jq -r -s '[.[].model] | unique | join(",")' "$LIVE/ollama.jsonl")" faux-modele:7b

# --- 2. Refus par le vrai runner -------------------------------------------------------------------
TP=1c7d3b63-9e5f-4c9f-8b62-402f2d1e0f22
TL=0b6c2a52-8d4e-4b8e-9a51-3f2f1c0d9e11
rec() { # id url hôte llm genre origine
	jq -n --arg id "$1" --arg url "$2" --arg host "$3" --argjson llm "$4" --arg kind "$5" --arg via "$6" \
		'{version: 1, target_id: $id, name: "essai", url: $url, scheme: "https", host: $host, port: 8443, addresses: ["192.0.2.20"],
		  active_allowed: true, expires_at: null, project_id: null, llm_app: $llm, kind: $kind, created_via: $via}' \
		> "$T/var/lib/scanoria/dast/targets/$1.json"
	chmod 0600 "$T/var/lib/scanoria/dast/targets/$1.json"
}
rec "$TP" https://boutique.exemple.test:8443/ boutique.exemple.test true permanent manual
rec "$TL" https://assistant.exemple.test:8443/v1/chat/completions assistant.exemple.test true permanent manual
job() { # id projet module version cible mode
	local up; up=$(uuid)
	mkdir -p "$T/var/lib/scanoria/uploads/$up"
	tar -C "$ROOT/modules/$3/testbed" -czf "$T/var/lib/scanoria/uploads/$up/source.tar.gz" .
	jq -cn --arg id "$1" --arg sid "$(uuid)" --arg up "$up" --arg p "$2" --arg m "$3" --arg v "$4" --arg tid "$5" --arg mode "$6" \
		--arg url "$(jq -r .url "$T/var/lib/scanoria/dast/targets/$5.json")" \
		'{schema: 1, id: $id, scan_id: $sid, project_id: $p, created_at: "2026-11-29T10:00:00Z",
		  source: {kind: "archive", upload_id: $up}, modules: [{id: $m, version: $v}],
		  dast: {target_id: $tid, url: $url, mode: $mode}}' > "$SCANS/jobs/incoming/$1.json"
	chmod 0600 "$SCANS/jobs/incoming/$1.json"
	"$RUNNER" --once 2> "$WORK/runner.err" || echo "runner : code $?"
	sed 's/^/     runner: /' "$WORK/runner.err" | tail -n 10
}
mod_of() { jq -c --arg m "$2" '.modules[] | select(.id == $m)' "$SCANS/results/$1/result.json" 2> /dev/null || echo '{}'; }

echo "::group::xalgorix"
if build_image xalgorix; then
	register xalgorix "${tag%:*}@$(podman image inspect --format '{{.Digest}}' "$tag")"
	n=$(wc -l < "$LIVE/ollama.jsonl")
	jid=$(uuid); job "$jid" "$PROJ" xalgorix "$(jq -r .version "$WORK/xalgorix.json")" "$TP" active
	expect "xalgorix : cible permanente refusée (skipped E_DAST_AI_REFUSED)" "$(mod_of "$jid" xalgorix | jq -r '.status + " " + .error.code')" "skipped E_DAST_AI_REFUSED"
	expect "xalgorix : rien envoyé au modèle" "$(wc -l < "$LIVE/ollama.jsonl")" "$n"
	after "xalgorix refusé"
fi
echo "::endgroup::"

if [[ -s "$WORK/garak-installed.json" ]]; then
	n=$(wc -l < "$LIVE/ollama.jsonl")
	jid=$(uuid); job "$jid" "$OPT_OUT" garak "$(jq -r .version "$WORK/garak.json")" "$TL" passive
	expect "aucun envoi à l'IA : garak skipped, E_RELAY_OPT_OUT" "$(mod_of "$jid" garak | jq -r '.status + " " + .error.code')" "skipped E_RELAY_OPT_OUT"
	expect "aucun envoi à l'IA : rien reçu par Ollama" "$(wc -l < "$LIVE/ollama.jsonl")" "$n"
	after "aucun envoi"
fi

echo
echo "b49-live : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
