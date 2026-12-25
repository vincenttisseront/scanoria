#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b46 — DAST sur cibles autorisées (0.10, chantier A, § 6.5, contrats 49 et
# 50), sans root : demande resolve-dast-target du vrai helper en mode test
# (SCANORIA_TEST_ROOT), ligne dast_targets servie par un faux psql, DNS par un
# faux resolvectl, adresses de l'appliance par un faux ip. Cas hostiles :
# paramètres piégés, ligne absente ou d'une autre cible, URL avec
# identifiants, schéma interdit, IPv6, IP non canonique, nom court, nom qui
# ne résout pas ou résout vers le bouclage, l'appliance, un réseau Podman
# interne, le lien local ou le CGNAT ; résolution changée (refusée sans
# confirmation, jamais élargie), résolution resserrée ; cible suspendue ou
# expirée (enregistrement retiré) ; lien symbolique posé à la place de
# l'enregistrement. Puis dastnet.check_job (contrat 50) : tâche sans bloc
# dast, enregistrement absent, expiré, URL différente, mode actif non permis.
# Puis convertisseurs SARIF de dast_run.py sur les sorties enregistrées, et
# manifestes zap, nuclei, nuclei-templates.
# Dépendances : bash, python3, python3-yaml, jq.

# Les motifs jq et les programmes sont volontairement entre apostrophes.
# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
PY="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
for t in python3 jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
python3 -c 'import yaml' 2> /dev/null || { echo "python3-yaml requis" >&2; exit 2; }

T="$TMP/root"
STUBS="$TMP/stubs"
CALLS="$TMP/calls.log"
mkdir -p "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/run/scanoria" "$T/etc/scanoria" "$STUBS" "$TMP/dns"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
unset SCANORIA_TEST_OWNER_UID SCANORIA_TEST_NOW

# runuser : psql sert la ligne ($TMP/row.json, vide = absente) et garde chaque script reçu.
cat > "$STUBS/runuser" <<-EOF
	#!/bin/bash
	if [[ " \$* " == *" -d scanoria "* ]]; then
		cat > "$TMP/psql.in"; cat "$TMP/psql.in" >> "$TMP/psql.all"
		grep -q 'json_build_object' "$TMP/psql.in" && cat "$TMP/row.json" 2> /dev/null
		exit 0
	fi
	exit 0
EOF
cat > "$STUBS/ip" <<-'EOF'
	#!/bin/bash
	if [[ "$2" == addr ]]; then
		printf '[{"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},{"ifname":"eth0","addr_info":[{"local":"192.0.2.5"}]}]\n'
		exit 0
	fi
	exit 2
EOF
cat > "$STUBS/resolvectl" <<-EOF
	#!/bin/bash
	name=\${!#}; type=\${*: -2:1}
	if [[ -f "$TMP/dns/\$name.\$type" ]]; then cat "$TMP/dns/\$name.\$type"
	else echo "\$name: resource record not found" >&2; exit 1; fi
EOF
for c in nft podman systemctl; do printf '#!/bin/bash\nexit 0\n' > "$STUBS/$c"; done
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
chmod 0755 "$STUBS"/*
: > "$CALLS"

dns() { # nom type adresse...
	local n=$1 t=$2; shift 2
	: > "$TMP/dns/$n.$t"
	for a in "$@"; do printf '%s IN %s %s  -- link: eth0\n' "$n" "$t" "$a" >> "$TMP/dns/$n.$t"; done
}
dns recette.exemple.test A 198.51.100.20
dns boucle.exemple.test A 127.0.0.1
dns appliance.exemple.test A 192.0.2.5
dns podman.exemple.test A 10.89.251.3
dns interne.exemple.test A 10.88.0.7
dns lien.exemple.test A 169.254.169.254
dns cgnat.exemple.test A 100.64.1.1
dns mixte.exemple.test A 198.51.100.21 127.0.0.2
dns six.exemple.test AAAA 2001:db8::5

TID=3c9d2e1f-7a6b-4c5d-8e9f-0a1b2c3d4e5f
REC="$T/var/lib/scanoria/dast/targets/$TID.json"
row() { # MODIFICATION_JQ : ligne servie par le faux psql
	jq -cn --arg id "$TID" "
	{id: \$id, name: \"recette\", url: \"https://recette.exemple.test/\", state: \"active\", kind: \"permanent\",
	 expires_at: null, mode: \"passive\", active_confirmed: false, project_id: null, llm_app: false,
	 created_via: \"manual\", addresses: []} | ${1:-.}" > "$TMP/row.json"
}
hx() { # PARAMS : résultat dans $R
	R=$("$HELPER" exec --origin cli --type resolve-dast-target --params "$1" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
}
code() { jq -r .code <<< "$R"; }
res() { hx "{\"target_id\":\"$TID\"${1:+,$1}}"; }

# === 1. Demandes hostiles (schéma) ====================================================
hx '{}'
expect "target_id manquant refusé" "$(code)" E_SCHEMA
hx '{"target_id":"1 OR 1=1"}'
expect "identifiant SQL piégé refusé" "$(code)" E_SCHEMA
hx "{\"target_id\":\"$TID\",\"url\":\"https://autre.exemple.test/\"}"
expect "URL dans la demande refusée (relue en base seulement)" "$(code)" E_SCHEMA
hx "{\"target_id\":\"$TID\",\"accept_change\":\"oui\"}"
expect "accept_change non booléen refusé" "$(code)" E_SCHEMA
hx "{\"target_id\":\"$TID\",\"addresses\":[\"203.0.113.9\"]}"
expect "adresses dans la demande refusées" "$(code)" E_SCHEMA

# === 2. Ligne relue en base ===========================================================
: > "$TMP/row.json"
res
expect "ligne absente" "$(code)" E_DAST_TARGET_NOT_FOUND
grep -q "\\\\set target '$TID'" "$TMP/psql.in" && grep -q ":'target'::uuid" "$TMP/psql.in" \
	&& ok "identifiant passé en variable psql, jamais dans le SQL" || ko "requête psql inattendue"
row ".id = \"11111111-2222-4333-8444-555555555555\""
res
[[ "$(code)" != OK ]] && ok "ligne d'une autre cible refusée ($(code))" || ko "ligne d'une autre cible acceptée"
row '.mode = "agressif"'
res
[[ "$(code)" != OK ]] && ok "mode inconnu refusé ($(code))" || ko "mode inconnu accepté"
row '.url = 12'
res
[[ "$(code)" != OK ]] && ok "URL non textuelle refusée ($(code))" || ko "URL non textuelle acceptée"

# === 2 bis. check-dast-dns (1.6.11, T8) : lecture seule ===============================
dq() { R=$("$HELPER" exec --origin cli --type check-dast-dns --params "$1" 2> "$TMP/helper.err") || true; }
dq "{\"target_id\":\"$TID\",\"host\":\"autre.exemple.test\"}"
expect "DNS : nom fourni dans la demande refusé" "$(code)" E_SCHEMA
row
printf 'recette.exemple.test IN CNAME ferme.exemple.test  -- link: eth0\n' > "$TMP/dns/recette.exemple.test.CNAME"
printf 'exemple.test IN CAA 0 issue "ac.exemple.test"  -- link: eth0\nexemple.test IN CAA 0 iodef "mailto:x"\n' > "$TMP/dns/exemple.test.CAA"
dns recette.exemple.test AAAA 2001:db8::5
dq "{\"target_id\":\"$TID\"}"
expect "DNS : alias, adresses et autorité permise du domaine parent" "$(jq -c '.output | [.cname, .ipv4, .ipv6, .caa.at, .caa.issuers, .pinned]' <<< "$R")" \
	'[["ferme.exemple.test"],["198.51.100.20"],["2001:db8::5"],"exemple.test",[{"tag":"issue","value":"ac.exemple.test"}],null]'
[[ ! -e "$REC" ]] && ok "DNS : aucun épinglage écrit" || ko "DNS : épinglage écrit"
printf 'recette.exemple.test IN CAA 0 iodef "mailto:x"  -- link: eth0\n' > "$TMP/dns/recette.exemple.test.CAA"
dq "{\"target_id\":\"$TID\"}"
expect "DNS : premier ensemble CAA trouvé, même sans règle d'émission (RFC 8659)" "$(jq -c '.output.caa' <<< "$R")" '{"at":"recette.exemple.test","issuers":[]}'
rm "$TMP/dns/recette.exemple.test.CAA" "$TMP/dns/exemple.test.CAA" "$TMP/dns/recette.exemple.test.AAAA"
dq "{\"target_id\":\"$TID\"}"
expect "DNS : aucune règle, aucune IPv6 (réponse vide, pas inconnue)" "$(jq -c '.output | [.caa, .ipv6]' <<< "$R")" '[{"at":null,"issuers":[]},[]]'
cp "$STUBS/resolvectl" "$TMP/resolvectl.sain"
printf '#!/bin/bash\necho "resolve call failed: Connection timed out" >&2\nexit 1\n' > "$STUBS/resolvectl"
dq "{\"target_id\":\"$TID\"}"
expect "DNS muet : tout est inconnu, jamais « aucun »" "$(jq -c '.output | [.cname, .ipv4, .ipv6, .caa]' <<< "$R")" '[null,null,null,null]'
cp "$TMP/resolvectl.sain" "$STUBS/resolvectl"
rm "$TMP/dns/recette.exemple.test.CNAME"
row '.url = "https://192.0.2.77/"'
dq "{\"target_id\":\"$TID\"}"
expect "DNS : adresse littérale, rien à lire" "$(jq -r .output.literal <<< "$R")" true
row '.state = "suspended"'
dq "{\"target_id\":\"$TID\"}"
expect "DNS : cible suspendue refusée" "$(code)" E_DAST_TARGET_STATE

# === 3. URL de la cible ===============================================================
for u in 'https://user:pw@recette.exemple.test/' 'ftp://recette.exemple.test/' 'https://[2001:db8::5]/' 'https://010.0.0.1/' \
	'https://recette/' 'https://recette.exemple.test:0/' 'https://recette.exemple.test:70000/' 'https://recette.exemple.test/a b'; do
	row ".url = \"$u\""
	res
	expect "URL refusée : $u" "$(code)" E_DAST_URL
done
[[ ! -e "$REC" ]] && ok "aucun enregistrement écrit pour une URL refusée" || ko "enregistrement écrit malgré une URL refusée"

# === 4. Résolution et adresses interdites ===============================================
row '.url = "https://inconnu.exemple.test/"'
res
expect "nom qui ne résout pas" "$(code)" E_DAST_UNRESOLVED
row '.url = "https://six.exemple.test/"'
res
expect "IPv6 seulement : refusée (réseau DAST en IPv4)" "$(code)" E_DAST_UNRESOLVED
for h in boucle appliance podman interne lien cgnat mixte; do
	row ".url = \"https://$h.exemple.test/\""
	res
	expect "adresse interdite : $h" "$(code)" E_DAST_FORBIDDEN_ADDRESS
done
for lit in 127.0.0.1 192.0.2.5 10.89.251.9 169.254.169.254; do
	row ".url = \"https://$lit/\""
	res
	expect "adresse littérale interdite : $lit" "$(code)" E_DAST_FORBIDDEN_ADDRESS
done
[[ ! -e "$REC" ]] && ok "aucun enregistrement pour une adresse interdite" || ko "enregistrement écrit malgré une adresse interdite"

# === 5. Succès : enregistrement root, adresses épinglées, mode =============================
row
: > "$TMP/psql.all"
res
expect "cible résolue et épinglée" "$(code)" OK
expect "adresses rendues" "$(jq -c .output.addresses <<< "$R")" '["198.51.100.20"]'
expect "port déduit du schéma" "$(jq -r .output.port <<< "$R")" 443
[[ -f "$REC" ]] && expect "enregistrement en 0600" "$(stat -c %a "$REC")" 600 || ko "enregistrement absent"
expect "enregistrement : adresses" "$(jq -c .addresses "$REC")" '["198.51.100.20"]'
expect "enregistrement : mode actif non permis (passif)" "$(jq -r .active_allowed "$REC")" false
expect "enregistrement : champs du contrat 50" "$(jq -c '[.version, .url, .host, .port, .kind, .llm_app, .created_via]' "$REC")" \
	'[1,"https://recette.exemple.test/","recette.exemple.test",443,"permanent",false,"manual"]'
jq -e 'has("auth") or has("auth_header") or has("secret")' "$REC" > /dev/null && ko "authentification dans l'enregistrement" \
	|| ok "aucune authentification dans l'enregistrement root"
grep -q "\\\\set addrs '198.51.100.20'" "$TMP/psql.all" && ok "adresses recopiées en base par variable psql" || ko "adresses non recopiées en base"
row '.mode = "active" | .active_confirmed = true'
res
expect "mode actif confirmé : permis" "$(jq -r .active_allowed "$REC")" true
row '.mode = "active" | .active_confirmed = false'
res
expect "mode actif non confirmé : refusé" "$(code)" E_DAST_MODE_NOT_CONFIRMED
[[ ! -e "$REC" ]] && ok "échec fermé : enregistrement retiré (plus de mode actif)" || ko "enregistrement actif conservé après un refus"
row
res
row '.url = "https://boucle.exemple.test/"'
res
[[ ! -e "$REC" ]] && ok "échec fermé : adresse devenue interdite, enregistrement retiré" || ko "enregistrement conservé après une adresse interdite"
row
res

# === 6. Résolution changée : jamais élargie sans confirmation =================================
dns recette.exemple.test A 198.51.100.20 203.0.113.30
row
res
expect "nouvelle adresse sans confirmation" "$(code)" E_DAST_RESOLUTION_CHANGED
expect "anciennes et nouvelles adresses rendues" "$(jq -c '[.output.previous, .output.resolved]' <<< "$R")" '[["198.51.100.20"],["198.51.100.20","203.0.113.30"]]'
expect "enregistrement inchangé" "$(jq -c .addresses "$REC")" '["198.51.100.20"]'
res '"accept_change":true'
expect "nouvelle adresse acceptée par un administrateur" "$(code)" OK
expect "enregistrement élargi après confirmation" "$(jq -c .addresses "$REC")" '["198.51.100.20","203.0.113.30"]'
dns recette.exemple.test A 203.0.113.30
res
expect "résolution resserrée : permise sans confirmation" "$(code)" OK
expect "épinglage resserré" "$(jq -c '[.output.changed, .output.addresses]' <<< "$R")" '[true,["203.0.113.30"]]'
dns recette.exemple.test A 198.51.100.20

# === 7. Cible suspendue, expirée, retirée : enregistrement retiré ===================================
row '.state = "suspended"'
res
expect "cible suspendue : enregistrement retiré" "$(jq -c '[.code, .output.state, .output.record]' <<< "$R")" '["OK","suspended","removed"]'
[[ ! -e "$REC" ]] && ok "enregistrement supprimé" || ko "enregistrement encore présent"
res
expect "retrait idempotent" "$(jq -r .output.record <<< "$R")" absent
row
res
row '.kind = "ephemeral" | .expires_at = "2020-01-01T00:00:00Z"'
res
expect "cible expirée : enregistrement retiré" "$(jq -c '[.output.state, .output.record]' <<< "$R")" '["expired","removed"]'
row '.state = "removed"'
res
expect "cible retirée" "$(jq -r .output.state <<< "$R")" removed

# === 8. Lien symbolique à la place de l'enregistrement ==================================================
mkdir -p "$(dirname "$REC")"
echo '{}' > "$TMP/victime.json"
ln -sf "$TMP/victime.json" "$REC"
row
res
expect "lien symbolique remplacé, jamais suivi" "$(cat "$TMP/victime.json")" '{}'
[[ -L "$REC" ]] && ko "lien symbolique conservé" || ok "enregistrement écrit à sa place (fichier ordinaire)"

# === 9. dastnet.check_job (contrat 50) ===================================================================
dn() { # CODE_PYTHON : sortie (code d'erreur ou OK)
	PYTHONPATH="$PY" python3 -I -c '
import json, sys
sys.path.insert(0, sys.argv[1])
from scanoria import dastnet
job = json.loads(sys.argv[2])
try:
    d, rec = dastnet.check_job(job, {"id": "zap"})
    print("OK", d["mode"], ",".join(rec["addresses"]))
except dastnet.DastNetError as e:
    print(e.code, e.cls)
' "$PY" "$1"
}
row
res
URL='https://recette.exemple.test/'
expect "tâche sans bloc dast" "$(dn '{}')" "E_DAST_NO_TARGET input"
expect "tâche autorisée (passif)" "$(dn "{\"dast\":{\"target_id\":\"$TID\",\"url\":\"$URL\",\"mode\":\"passive\"}}")" "OK passive 198.51.100.20"
expect "URL différente de la cible autorisée" "$(dn "{\"dast\":{\"target_id\":\"$TID\",\"url\":\"https://autre.exemple.test/\",\"mode\":\"passive\"}}")" "E_DAST_TARGET_REFUSED input"
expect "mode actif non permis" "$(dn "{\"dast\":{\"target_id\":\"$TID\",\"url\":\"$URL\",\"mode\":\"active\"}}")" "E_DAST_TARGET_REFUSED input"
expect "mode inconnu" "$(dn "{\"dast\":{\"target_id\":\"$TID\",\"url\":\"$URL\",\"mode\":\"agressif\"}}")" "E_DAST_TARGET_REFUSED input"
expect "cible inconnue" "$(dn "{\"dast\":{\"target_id\":\"11111111-2222-4333-8444-555555555555\",\"url\":\"$URL\",\"mode\":\"passive\"}}")" "E_DAST_TARGET_REFUSED input"
expect "identifiant piégé" "$(dn "{\"dast\":{\"target_id\":\"../../etc/passwd\",\"url\":\"$URL\",\"mode\":\"passive\"}}")" "E_DAST_TARGET_REFUSED input"
jq '.expires_at = "2020-01-01T00:00:00Z"' "$REC" > "$TMP/rec.json" && cp "$TMP/rec.json" "$REC"
expect "enregistrement expiré" "$(dn "{\"dast\":{\"target_id\":\"$TID\",\"url\":\"$URL\",\"mode\":\"passive\"}}")" "E_DAST_TARGET_REFUSED input"
row '.mode = "active" | .active_confirmed = true'
res
expect "mode actif permis après confirmation" "$(dn "{\"dast\":{\"target_id\":\"$TID\",\"url\":\"$URL\",\"mode\":\"active\"}}")" "OK active 198.51.100.20"

# Bail réseau : cible injoignable = erreur d'infrastructure (verdict non concluant), jamais « aucun résultat ».
out=$(SCANORIA_TEST_DAST_REACHABLE=0 PYTHONPATH="$PY" python3 -I -c '
import json, sys
sys.path.insert(0, sys.argv[1])
from scanoria import dastnet
job = {"dast": {"target_id": sys.argv[2], "url": sys.argv[3], "mode": "passive"}}
try:
    with dastnet.Lease(job, None, {"id": "zap", "scan": {"network": "target"}}):
        print("OUVERT")
except dastnet.DastNetError as e:
    print(e.code, e.cls)
' "$PY" "$TID" "$URL")
expect "cible injoignable" "$out" "E_DAST_UNREACHABLE infra"
# Arguments podman : jamais l'authentification dans l'argv, réseau propre, DNS coupé.
out=$(SCANORIA_TEST_DAST_REACHABLE=1 PYTHONPATH="$PY" python3 -I -c '
import json, sys
sys.path.insert(0, sys.argv[1])
from scanoria import dastnet
auth = "Cookie: session=" + "f" * 32
job = {"dast": {"target_id": sys.argv[2], "url": sys.argv[3], "mode": "passive", "auth_header": auth}}
with dastnet.Lease(job, None, {"id": "zap", "scan": {"network": "target"}}) as dl:
    a = dl.args(["podman", "run", "--network=none", "--tmpfs=/tmp:size=64m", "image"])
    print(json.dumps({"argv_auth": any(auth in x or "session=" in x for x in a), "none": "--network=none" in a,
                      "dns": "--dns=none" in a, "net": any(x.startswith("scanoria-dast-") for x in a),
                      "env": dl.secret_env().get("SCANORIA_DAST_AUTH_HEADER") == auth, "secrets": auth in dl.secrets(),
                      "summary_auth": "auth" in json.dumps(dl.summary())}))
' "$PY" "$TID" "$URL" 2> "$TMP/lease.err" || true)
if [[ -n "$out" ]]; then
	expect "bail : argv, réseau, DNS et secrets" "$out" '{"argv_auth": false, "none": false, "dns": true, "net": true, "env": true, "secrets": true, "summary_auth": false}'
else
	ko "bail réseau en mode test ($(head -c 300 "$TMP/lease.err"))"
fi

# === 10. Convertisseurs SARIF (sorties enregistrées) ===============================================
for m in zap nuclei; do
	native=$(ls "$ROOT/modules/$m/tests/"native.*)
	python3 -I "$ROOT/tests/lib/dast_convert.py" "$m" "$native" "$TMP/$m.sarif"
	if diff -q <(jq -S . "$TMP/$m.sarif") <(jq -S . "$ROOT/modules/$m/tests/converted.sarif") > /dev/null; then
		ok "$m : conversion identique à converted.sarif"
	else
		ko "$m : conversion différente de converted.sarif"
		diff <(jq -S . "$TMP/$m.sarif") <(jq -S . "$ROOT/modules/$m/tests/converted.sarif") | head -n 20
	fi
	expect "$m : SARIF 2.1.0" "$(jq -r .version "$TMP/$m.sarif")" 2.1.0
	jq -e '[.runs[].results[].level] | all(. == "error" or . == "warning" or . == "note" or . == "none")' "$TMP/$m.sarif" > /dev/null \
		&& ok "$m : niveaux SARIF valides" || ko "$m : niveau SARIF invalide"
	jq -e '[.runs[].tool.driver.rules[].properties.severity] | all(type == "string")' "$TMP/$m.sarif" > /dev/null \
		&& ok "$m : gravité native sur chaque règle (G5)" || ko "$m : gravité native absente"
	grep -q 'jeton-factice-a-masquer' "$TMP/$m.sarif" && ko "$m : secret recopié" || ok "$m : secret masqué"
	jq -e '[.runs[].results[].locations[]?.physicalLocation.artifactLocation.uri] | all(test("^[a-z]+:") | not)' "$TMP/$m.sarif" > /dev/null \
		&& ok "$m : emplacements relatifs (aucun schéma d'URL)" || ko "$m : emplacement avec schéma"
done
grep -Eq '"(request|response|curl-command)"' "$TMP/nuclei.sarif" && ko "nuclei : requête ou réponse recopiée" || ok "nuclei : ni requête ni réponse recopiée"

# === 11. Manifestes =========================================================================================
mf() { python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$ROOT/modules/$1/module.yaml"; }
for m in zap nuclei; do
	J=$(mf "$m")
	expect "$m : réseau target" "$(jq -r .scan.network <<< "$J")" target
	expect "$m : catégorie dast seule" "$(jq -c .categories <<< "$J")" '["dast"]'
	expect "$m : sortie SARIF 2.1.0" "$(jq -r .outputs.sarif.version <<< "$J")" 2.1.0
	jq -e '.license.spdx and (.license.url | startswith("https://"))' <<< "$J" > /dev/null \
		&& grep -Eq '^# .*relevé le 20[0-9]{2}-[0-9]{2}-[0-9]{2}' "$ROOT/modules/$m/module.yaml" \
		&& ok "$m : licence revérifiée (date du relevé et source)" || ko "$m : licence sans date ni source"
	jq -e '.testbed.expect | length > 0' <<< "$J" > /dev/null && ok "$m : banc d'essai avec résultat attendu (F12)" || ko "$m : banc d'essai sans attente"
	[[ -f "$ROOT/modules/$m/testbed/site/index.html" ]] && ok "$m : application d'essai locale" || ko "$m : application d'essai absente"
done
J=$(mf zap)
[[ "$(jq -r .image <<< "$J")" =~ @sha256:[0-9a-f]{64}$ ]] && ok "zap : image épinglée par empreinte" || ko "zap : image non épinglée"
J=$(mf nuclei-templates)
expect "nuclei-templates : base hors ligne (feed git-tree)" "$(jq -c '[.type, .feed.format]' <<< "$J")" '["feed","git-tree"]'
[[ "$(jq -r .feed.source.tree <<< "$J")" =~ ^[0-9a-f]{40}$ ]] && ok "nuclei-templates : arbre épinglé" || ko "nuclei-templates : arbre non épinglé"
[[ "$(jq -r .feed.source.ref <<< "$J")" =~ /[0-9a-f]{40}$ ]] && ok "nuclei-templates : révision épinglée par commit" || ko "nuclei-templates : révision non épinglée"

echo "b46 : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
