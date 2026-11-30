#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b52 — connexion unique des modules par le fournisseur OIDC de la console (1.0,
# chantier B, contrat 56), sans root.
#  1. Demandes configure-service-sso hostiles au vrai helper (SCANORIA_TEST_ROOT) :
#     schéma (identifiant piégé, champ en trop, secret glissé dans la demande),
#     module sans OIDC (SonarQube Community, DefectDojo libre), module absent ou
#     désactivé.
#  2. Fournisseur relu en base par un faux psql : aucun fournisseur, émetteur en
#     http ou avec « .. », client confidentiel sans client public déclaré,
#     revendication pointée, groupe sans rôle, adresse de bouclage ou de
#     l'appliance refusée.
#  3. Rendu : EnvironmentFile ALPINE_OIDC_* (0600, aucun secret), unité Quadlet,
#     /etc/hosts épinglé, sortie nftables vers l'émetteur seul, /static/config.json
#     servi par nginx, groupes OIDC rattachés aux équipes de Dependency-Track
#     (faux service) : admin → Administrators, autres → lecture seule ; idempotence ;
#     changement de groupes ; AC propre ajoutée au magasin Java.
#  4. Retour arrière : santé en échec, émetteur injoignable depuis le module.
#  5. Retrait ou changement du fournisseur : retour au compte local signalé
#     (« reverted »), groupes gérés retirés ; désinstallation.
# Dépendances : bash, python3 (PyYAML), jq, openssl.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
TMP=$(mktemp -d)
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2> /dev/null || true; done; rm -rf "$TMP"; }
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
for t in python3 jq openssl; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
python3 -c 'import yaml' || { echo "PyYAML manquant (python3-yaml)" >&2; exit 2; }

T="$TMP/root"
STUBS="$TMP/stubs"
CALLS="$TMP/calls.log"
DT_ID=dependency-track
SEC="$T/var/lib/scanoria/modules/$DT_ID/secrets"
mkdir -p "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/run/scanoria" "$T/etc/scanoria/nftables" \
	"$T/etc/scanoria/pki/ca" "$T/etc/scanoria/pki/feeds" "$T/etc/nginx/scanoria.d" "$SEC" "$STUBS" "$TMP/dns"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS" SCANORIA_TEST_HEALTH_TIMEOUT=1
unset SCANORIA_TEST_OWNER_UID SCANORIA_TEST_NOW

# --- AC interne et AC propre du fournisseur (générées à l'exécution) ---------------------
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b52 AC interne" \
	-keyout "$TMP/ca.key" -out "$T/etc/scanoria/pki/ca/ca.crt" 2> /dev/null
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b52 AC entreprise" \
	-keyout "$TMP/idp.key" -out "$TMP/idp-ca.pem" 2> /dev/null
cp "$T/etc/scanoria/pki/ca/ca.crt" "$T/etc/scanoria/pki/feeds/fullchain.pem"

log_call() { printf 'jq -cn --arg c %s %s >> "%s"\n' "$1" "'[\$c] + \$ARGS.positional' --args -- \"\$@\"" "$CALLS"; }
for c in systemctl nginx nft; do
	cat > "$STUBS/$c" <<-EOF
		#!/bin/bash
		$(log_call "$c")
		[[ "\$1" == restart && -f "$TMP/restart-rc" ]] && exit "\$(cat "$TMP/restart-rc")"
		exit 0
	EOF
done
# curl : santé du service, 503 tant que l'environnement contient le motif du fichier
# health (configuration qui casse le service), 200 sinon.
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	if [[ -s "$TMP/health" ]] && grep -qF -f "$TMP/health" "$T/etc/scanoria/sso/$DT_ID/env" 2> /dev/null; then printf 503; else printf 200; fi
EOF
cat > "$STUBS/runuser" <<-EOF
	#!/bin/bash
	$(log_call runuser)
	if [[ " \$* " == *" -d scanoria "* ]]; then cat > "$TMP/psql.in"; cat "$TMP/row.json" 2> /dev/null; exit 0; fi
	exit 0
EOF
printf '#!/bin/sh\nprintf %s\n' "'{\"code\":\"OK\",\"message\":\"\",\"output\":{}}'" > "$STUBS/scanoria-ca"
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
# podman : construction du magasin Java simulée (même sortie que le keytool de l'image).
cat > "$STUBS/podman" <<EOF
#!/usr/bin/env python3
import json, os, subprocess, sys
a = sys.argv[1:]
with open("$TMP/podman.log", "a") as f:
    f.write(json.dumps(a) + "\n")
if a[:1] != ["run"]:
    sys.exit(0)
vols = dict(reversed(x.split(":")[:2]) for i, x in enumerate(a) if i and a[i - 1] == "-v")
indir, outdir = vols["/in"], vols["/out"]
fp = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", indir + "/ca.crt"],
                    capture_output=True, text=True).stdout.strip().split("=", 1)[1]
open(outdir + "/cacerts", "wb").write(b"\xfe\xed\xfe\xed" + b"x" * 64)
open(outdir + "/java_home", "w").write("/opt/java/openjdk")
open(outdir + "/list.txt", "w").write("Alias name: scanoria-appliance-ca\nSHA256: %s\n" % fp)
open("$TMP/truststore-idp", "w").write("yes" if os.path.exists(indir + "/idp.crt") else "no")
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
chmod 0755 "$STUBS"/*
: > "$CALLS"
dns() { # nom type adresse...
	local n=$1 t=$2; shift 2
	: > "$TMP/dns/$n.$t"
	for a in "$@"; do printf '%s IN %s %s  -- link: eth0\n' "$n" "$t" "$a" >> "$TMP/dns/$n.$t"; done
}
dns idp.exemple.test A 198.51.100.30
dns boucle.exemple.test A 127.0.0.1
dns appliance.exemple.test A 192.0.2.5

# --- Faux Dependency-Track ---------------------------------------------------------------
ADMIN_PW="Dt#$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')9a"
STATE="$TMP/dt.json"
jq -n --arg p "$ADMIN_PW" '{admin_password: $p, force_change: false, oidc_available: true, projects: {},
	teams: [{uuid: "0b0b0b0b-0000-4000-8000-000000000001", name: "Administrators",
	         permissions: [{name: "ACCESS_MANAGEMENT"}, {name: "SYSTEM_CONFIGURATION"}], apiKeys: []}]}' > "$STATE"
python3 -I "$ROOT/tests/lib/fake_dtrack.py" "$STATE" "$TMP/dt-port" "$TMP/dt.log" &
PIDS+=($!)
for _ in $(seq 50); do [[ -s "$TMP/dt-port" ]] && break; sleep 0.1; done
DT_PORT=$(cat "$TMP/dt-port")
printf '%s\n' "$ADMIN_PW" > "$SEC/admin-password"
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$SEC/db-password"
chmod 0600 "$SEC"/*
st() { jq -r "$1" "$STATE"; }

# Registre : Dependency-Track installé (manifeste du dépôt), SonarQube et DefectDojo aussi.
for m in dependency-track sonarqube defectdojo; do
	python3 -c 'import json, sys, yaml; json.dump(yaml.safe_load(open(sys.argv[1])), sys.stdout)' \
		"$ROOT/modules/$m/module.yaml" > "$TMP/$m.json"
done
registry() { # MODIFICATION_JQ
	jq -n --slurpfile d "$TMP/dependency-track.json" --slurpfile s "$TMP/sonarqube.json" \
		--slurpfile o "$TMP/defectdojo.json" --argjson port "$DT_PORT" "
	{modules: {
	  \"dependency-track\": {manifest: \$d[0], status: \"healthy\", enabled: true, options: {}, host_port: \$port, subnet: 3, installed_at: \"2026-11-30T00:00:00Z\"},
	  \"sonarqube\": {manifest: \$s[0], status: \"healthy\", enabled: true, options: {branches: false}, host_port: 18002, subnet: 4},
	  \"defectdojo\": {manifest: \$o[0], status: \"healthy\", enabled: true, options: {export: true}, host_port: 18003, subnet: 5}},
	 operations: []} | .modules[].installed_at = \"2026-11-30T00:00:00Z\" | ${1:-.}" > "$T/var/lib/scanoria/modules/installed.json"
}
registry
# Magasin Java déjà construit pour l'AC interne (sans AC propre du fournisseur).
CA_SHA=$(openssl x509 -in "$T/etc/scanoria/pki/ca/ca.crt" -outform DER | sha256sum | cut -d' ' -f1)
jq -n --arg c "$CA_SHA" --arg i "$(jq -r .image "$TMP/dependency-track.json")" \
	'{ca_sha256: $c, image: $i, java_home: "/opt/java/openjdk"}' > "$SEC/truststore.json"
printf 'magasin' > "$SEC/truststore"
chmod 0600 "$SEC/truststore" "$SEC/truststore.json"

PROV=4d6c2b1a-9e8f-4a7b-8c6d-5e4f3a2b1c0d
row() { # MODIFICATION_JQ : ligne servie par le faux psql (fournisseur et réglage)
	jq -cn --arg p "$PROV" "
	{provider: {id: \$p, name: \"entreprise\", public: true,
	   config: {issuer: \"https://idp.exemple.test/realms/scanoria\", client_id: \"scanoria-console\",
	            groups_claim: \"groups\", username_claim: \"preferred_username\", scopes: [\"openid\", \"profile\", \"email\"]},
	   group_roles: [{group: \"admins-securite\", role: \"admin\"}, {group: \"dev\", role: \"operator\"}, {group: \"audit\", role: \"viewer\"}]},
	 settings: {\"dependency-track\": {enabled: true, client_id: null}}} | ${1:-.}" > "$TMP/row.json"
}
row

hx() { # TYPE PARAMS : résultat dans $R
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
}
code() { jq -r .code <<< "$R"; }
sso() { hx configure-service-sso "{\"module_id\":\"${1:-$DT_ID}\"}"; }
status() { jq -r --arg m "${2:-$DT_ID}" ".modules[\$m]$1" "$T/var/lib/scanoria/sso/status.json"; }
ENVF="$T/etc/scanoria/sso/$DT_ID/env"
UNIT="$T/etc/containers/systemd/scanoria-mod-$DT_ID.container"
NFTF="$T/etc/scanoria/nftables/svc-egress.nft"
INC="$T/etc/nginx/scanoria-sso/$DT_ID.inc"
CFGJ="$T/etc/nginx/scanoria-sso/$DT_ID.config.json"
groups_of() { # équipe des groupes OIDC du faux service : « groupe=équipe » triés
	jq -r '. as $s | [.oidc_groups[]? | .name + "=" + ([.teams[] as $t | $s.teams[] | select(.uuid == $t) | .name] | join("+"))] | sort | join(",")' "$STATE"
}

# === 1. Demandes hostiles (schéma) et modules sans OIDC ==================================
hx configure-service-sso '{}'
expect "module_id manquant refusé" "$(code)" E_SCHEMA
hx configure-service-sso '{"module_id":"../etc"}'
expect "module_id piégé refusé" "$(code)" E_SCHEMA
hx configure-service-sso '{"module_id":"dependency-track","client_secret":"x"}'
expect "secret glissé dans la demande refusé" "$(code)" E_SCHEMA
hx configure-service-sso '{"module_id":"dependency-track","issuer":"https://evil.exemple.test"}'
expect "émetteur glissé dans la demande refusé" "$(code)" E_SCHEMA
sso sonarqube
expect "SonarQube Community : pas de connexion unique" "$(code)/$(jq -r .output.reason <<< "$R")" E_SSO_UNSUPPORTED/community-no-oidc
sso defectdojo
expect "DefectDojo libre : pas de connexion unique" "$(code)/$(jq -r .output.reason <<< "$R")" E_SSO_UNSUPPORTED/pro-only
registry 'del(.modules["dependency-track"])'
sso
expect "module absent" "$(code)" E_PRECONDITION
registry '.modules["dependency-track"].enabled = false | .modules["dependency-track"].status = "disabled"'
sso
expect "module désactivé" "$(code)" E_PRECONDITION
registry
[[ -e "$ENVF" ]] && ko "aucune configuration écrite par une demande refusée" || ok "aucune configuration écrite par une demande refusée"

# === 2. Fournisseur relu en base ===========================================================
row '.provider = null'
sso
expect "aucun fournisseur actif : compte local" "$(code)/$(status .state)/$(status .reason)" OK/disabled/no-provider
grep -q ":'key'" "$TMP/psql.in" && grep -q "kind = 'oidc' AND p.enabled" "$TMP/psql.in" \
	&& ok "fournisseur relu en base (variable psql, OIDC actif seulement)" || ko "requête psql inattendue"
grep -q "secret\|credential_id," "$TMP/psql.in" && grep -q "secret_enc" "$TMP/psql.in" \
	&& ko "le secret client est lu" || ok "le secret client n'est jamais lu (client public)"
for bad in 'http://idp.exemple.test' 'https://idp.exemple.test/../x' 'https://user@idp.exemple.test' \
	'https://idp.exemple.test/?a=b' 'https://idp.exemple.test:99999'; do
	row ".provider.config.issuer = \"$bad\""
	sso
	expect "émetteur refusé : $bad" "$(code)" E_SSO_PROVIDER
done
row '.provider.public = false'
sso
expect "client confidentiel sans client public déclaré" "$(code)/$(status .state)" E_SSO_CLIENT/error
row '.provider.public = false | .settings["dependency-track"].client_id = "dt public;rm"'
sso
expect "client public piégé refusé" "$(code)" E_SSO_CLIENT
row '.provider.config.groups_claim = "realm_access.roles"'
sso
expect "revendication pointée refusée (Dependency-Track)" "$(code)" E_SSO_CLAIM
row '.provider.group_roles = [{group: "dev", role: "root"}]'
sso
expect "rôle inconnu refusé" "$(code)" E_SSO_PROVIDER
row '.provider.group_roles = []'
sso
expect "aucun groupe : refus (jamais de rôle implicite)" "$(code)" E_SSO_PROVIDER
row '.provider.config.issuer = "https://boucle.exemple.test"'
sso
expect "émetteur en bouclage refusé" "$(code)" E_SSO_ISSUER
row '.provider.config.issuer = "https://appliance.exemple.test"'
sso
expect "émetteur sur l'appliance refusée" "$(code)" E_SSO_ISSUER
row '.provider.config.issuer = "https://inconnu.exemple.test"'
sso
expect "émetteur qui ne résout pas" "$(code)" E_SSO_ISSUER
[[ -e "$ENVF" || -e "$INC" ]] && ko "rien écrit après les refus" || ok "rien écrit après les refus"

# === 3. Activation et rendu =================================================================
row
: > "$CALLS"
sso
expect "activation" "$(code)/$(jq -r .output.state <<< "$R")/$(status .state)" OK/active/active
expect "EnvironmentFile 0600" "$(stat -c %a "$ENVF")" 600
grep -qx 'ALPINE_OIDC_ENABLED=true' "$ENVF" && grep -qx 'ALPINE_OIDC_ISSUER=https://idp.exemple.test/realms/scanoria' "$ENVF" \
	&& grep -qx 'ALPINE_OIDC_CLIENT_ID=scanoria-console' "$ENVF" && grep -qx 'ALPINE_OIDC_TEAMS_CLAIM=groups' "$ENVF" \
	&& grep -qx 'ALPINE_OIDC_TEAM_SYNCHRONIZATION=true' "$ENVF" && grep -qx 'ALPINE_OIDC_USER_PROVISIONING=true' "$ENVF" \
	&& ok "variables ALPINE_OIDC_* rendues" || { ko "variables ALPINE_OIDC_*"; cat "$ENVF"; }
grep -qi 'secret\|password' "$ENVF" && ko "aucun secret dans l'environnement" || ok "aucun secret dans l'environnement"
grep -qx "EnvironmentFile=$ENVF" "$UNIT" && ok "unité : EnvironmentFile de la connexion unique" || { ko "unité : EnvironmentFile"; cat "$UNIT"; }
grep -q -- '--add-host=idp.exemple.test:198.51.100.30' "$UNIT" && ok "unité : émetteur épinglé (/etc/hosts)" || ko "unité : émetteur épinglé"
grep -q 'ip saddr 10.90.3.0/24 ip daddr { 198.51.100.30 } tcp dport 443 counter accept' "$NFTF" \
	&& ok "sortie : émetteur seul, sur son port" || { ko "sortie nftables"; cat "$NFTF"; }
grep -q 'ip saddr 10.90.3.0/24 counter reject' "$NFTF" && ok "sortie : le reste reste fermé" || ko "sortie : rejet final"
jq -e '.OIDC_ISSUER == "https://idp.exemple.test/realms/scanoria" and .OIDC_CLIENT_ID == "scanoria-console" and .OIDC_FLOW == "code"
	and (.OIDC_SCOPE | split(" ") | index("groups")) and .API_BASE_URL == ""' "$CFGJ" > /dev/null \
	&& ok "frontal : /static/config.json (flux code, PKCE)" || { ko "frontal : config.json"; cat "$CFGJ"; }
grep -q 'location = /static/config.json' "$INC" && grep -q "alias /etc/nginx/scanoria-sso/$DT_ID.config.json;" "$INC" \
	&& ok "nginx : emplacement servi par l'appliance" || ko "nginx : emplacement"
grep -q "include /etc/nginx/scanoria-sso/$DT_ID.inc\*;" "$T/etc/nginx/scanoria.d/module-$DT_ID.conf" \
	&& ok "nginx : inclus dans le site du module" || ko "nginx : inclusion"
expect "groupes rattachés : admin → Administrators, autres → lecture" "$(groups_of)" \
	"admins-securite=Administrators,audit=Scanoria (lecture),dev=Scanoria (lecture)"
expect "équipe de lecture : lecture seule" \
	"$(jq -r '[.teams[] | select(.name == "Scanoria (lecture)") | .permissions[].name] | sort | join(",")' "$STATE")" \
	"VIEW_PORTFOLIO,VIEW_VULNERABILITY"
grep -q '"restart","scanoria-mod-dependency-track.service"' "$CALLS" && ok "unité redémarrée" || ko "unité redémarrée"
expect "mot de passe admin local inchangé (secours)" "$(st .admin_password)" "$ADMIN_PW"
grep -rqF "$ADMIN_PW" "$T/etc" "$T/var/lib/scanoria/sso" "$CALLS" 2> /dev/null && ko "mot de passe admin hors de son fichier" \
	|| ok "mot de passe admin jamais recopié"
sso
expect "idempotent (rien à changer)" "$(code)/$(jq -r .output.changed <<< "$R")" OK/false

# Une permission ajoutée à la main à l'équipe de lecture est retirée (jamais plus que la lecture).
jq '(.teams[] | select(.name == "Scanoria (lecture)") | .permissions) += [{name: "PORTFOLIO_MANAGEMENT"}]' "$STATE" > "$STATE.n" && mv "$STATE.n" "$STATE"
row '.provider.group_roles = [{group: "admins-securite", role: "admin"}, {group: "dev", role: "admin"}]'
sso
expect "groupes changés : dev promu, audit retiré" "$(code)/$(groups_of)" "OK/admins-securite=Administrators,dev=Administrators"
expect "permission en trop retirée" \
	"$(jq -r '[.teams[] | select(.name == "Scanoria (lecture)") | .permissions[].name] | sort | join(",")' "$STATE")" \
	"VIEW_PORTFOLIO,VIEW_VULNERABILITY"

row ".provider.config.ca = $(jq -Rs . < "$TMP/idp-ca.pem")"
sso
expect "AC propre du fournisseur : ajoutée au magasin Java" "$(code)/$(cat "$TMP/truststore-idp" 2> /dev/null)" OK/yes
row '.provider.config.ca = "-----BEGIN CERTIFICATE-----\nZZZ\n-----END CERTIFICATE-----"'
sso
expect "AC propre illisible refusée, configuration en place gardée" "$(code)/$(status .state)" OK/disabled
# (fournisseur devenu inutilisable : retour au compte local, signalé)
expect "retour signalé" "$(status .reverted)/$(status .reason)" true/provider-unusable

# Client public propre à Dependency-Track, fournisseur confidentiel (cas Keycloak).
row '.provider.public = false | .settings["dependency-track"].client_id = "scanoria-dtrack"'
sso
expect "client public déclaré pour le module" "$(code)/$(grep -c 'ALPINE_OIDC_CLIENT_ID=scanoria-dtrack' "$ENVF")" OK/1

# === 4. Retour arrière ======================================================================
cp "$ENVF" "$TMP/env.before"
printf 'scanoria-dtrack-2' > "$TMP/health"
row '.settings["dependency-track"].client_id = "scanoria-dtrack-2" | .provider.public = false'
sso
rm -f "$TMP/health"
expect "santé en échec : retour arrière" "$(code)/$(jq -r .output.rolled_back <<< "$R")" E_SSO_ROLLED_BACK/true
cmp -s "$ENVF" "$TMP/env.before" && ok "configuration précédente remise" || ko "configuration précédente remise"
expect "état : toujours actif, erreur signalée" "$(status .state)/$(status .code)" active/E_HEALTH_ROLLED_BACK
jq '.oidc_available = false' "$STATE" > "$STATE.n" && mv "$STATE.n" "$STATE"
sso
expect "émetteur injoignable depuis le module : retour arrière" "$(code)" E_SSO_ISSUER
cmp -s "$ENVF" "$TMP/env.before" && ok "configuration précédente remise (émetteur)" || ko "configuration remise (émetteur)"
jq '.oidc_available = true' "$STATE" > "$STATE.n" && mv "$STATE.n" "$STATE"

# === 5. Retrait du fournisseur, désactivation, désinstallation =============================
row '.provider = null'
sso
expect "fournisseur retiré : compte local, signalé" "$(code)/$(status .state)/$(status .reason)/$(status .reverted)" \
	OK/disabled/provider-removed/true
[[ ! -e "$ENVF" && ! -e "$INC" && ! -e "$CFGJ" ]] && ok "configuration retirée" || ko "configuration retirée"
grep -q "EnvironmentFile=$ENVF" "$UNIT" && ko "unité sans connexion unique" || ok "unité sans connexion unique"
grep -q '198.51.100.30' "$NFTF" && ko "sortie refermée" || ok "sortie refermée"
expect "groupes gérés retirés" "$(groups_of)" ""
row
sso
expect "réactivation" "$(code)/$(status .state)" OK/active
# API indisponible pendant la désactivation : OIDC coupé quand même, groupes restés ;
# la réactivation suivante retire tout groupe rattaché à nos équipes hors de sa cible.
jq '.oidc_delete_error = true' "$STATE" > "$STATE.n" && mv "$STATE.n" "$STATE"
row '.provider = null'
sso
expect "désactivation malgré l'API en erreur" "$(code)/$(status .state)" OK/disabled
[[ ! -e "$ENVF" ]] && ok "OIDC coupé (aucun groupe ne donne de droit)" || ko "OIDC encore actif"
expect "groupes restés dans Dependency-Track" "$(groups_of)" \
	"admins-securite=Administrators,audit=Scanoria (lecture),dev=Scanoria (lecture)"
jq '.oidc_delete_error = false' "$STATE" > "$STATE.n" && mv "$STATE.n" "$STATE"
row '.provider.group_roles = [{group: "nouveaux-admins", role: "admin"}]'
sso
expect "réactivation : restes retirés, seule la cible donne des droits" "$(code)/$(groups_of)" "OK/nouveaux-admins=Administrators"
# Fournisseur modifié sans effet : applied_at rafraîchi (la console ne rejoue pas sans fin).
at1=$(status .applied_at)
sleep 1
sso
expect "inchangé : idempotent" "$(code)/$(jq -r .output.changed <<< "$R")" OK/false
[[ "$(status .applied_at)" > "$at1" ]] && ok "inchangé : applied_at rafraîchi" || ko "inchangé : applied_at ($at1 → $(status .applied_at))"
# Première activation dont l'OIDC échoue : groupes posés puis retirés.
row '.provider = null'
sso
jq '.oidc_available = false' "$STATE" > "$STATE.n" && mv "$STATE.n" "$STATE"
row
sso
expect "première activation en échec" "$(code)/$(status .state)" E_SSO_ISSUER/error
expect "première activation en échec : aucun groupe laissé" "$(groups_of)" ""
jq '.oidc_available = true' "$STATE" > "$STATE.n" && mv "$STATE.n" "$STATE"
row
sso
expect "réactivation" "$(code)/$(status .state)" OK/active
row '.settings["dependency-track"].enabled = false'
sso
expect "désactivation voulue : compte local, sans « reverted »" "$(code)/$(status .state)/$(status .reverted)" OK/disabled/null
row
sso
hx uninstall-module '{"id":"dependency-track","keep_data":false}'
[[ ! -e "$T/etc/scanoria/sso/$DT_ID" && "$(status .state)" == null ]] && ok "désinstallation : connexion unique oubliée" \
	|| { ko "désinstallation : connexion unique oubliée ($(code))"; tail -5 "$TMP/helper.err"; }

# === Fuites =================================================================================
grep -rqi 'client_secret\|idp-secret' "$T/etc/scanoria/sso" "$T/etc/nginx/scanoria-sso" "$T/var/lib/scanoria/sso" 2> /dev/null \
	&& ko "aucun secret dans les fichiers de la connexion unique" || ok "aucun secret dans les fichiers de la connexion unique"

printf '\n%d réussis, %d échoués\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
