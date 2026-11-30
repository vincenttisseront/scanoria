#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b52-live — connexion unique des modules (1.0, chantier B, contrat 56) contre
# un VRAI fournisseur OIDC et un VRAI Dependency-Track (job CI sso-live,
# machine de test root jetable). Le helper tourne en mode test sur une racine
# temporaire, mais podman, systemd (Quadlet), nftables, PostgreSQL 16 et les
# images sont les vrais :
#   1. fournisseur OIDC réel (mock-oauth2-server, MIT, épinglé par empreinte) en
#      HTTPS sur 198.51.100.10 (RFC 5737), certificat d'une AC jetable pour
#      idp.exemple.test ; Dependency-Track réel installé par le helper ;
#   2. ligne auth_providers en vraie base (migrations de la console), client
#      public, groupes → rôles ; « configure-service-sso » : émetteur épinglé,
#      AC importée dans le magasin Java, sortie nftables vers l'émetteur seul,
#      config.json du frontal, équipes et groupes OIDC posés ;
#   3. connexions réelles (code d'autorisation → jetons → /user/oidc/login) :
#      groupe admin → Administrators, groupe lecteur → lecture seule, groupe
#      inconnu → aucun droit ; le compte admin local reste valable, et
#      reset-service-admin fonctionne SSO actif ;
#   4. émetteur cassé : retour arrière, configuration précédente remise ;
#   5. fournisseur retiré : retour aux comptes locaux, signalé ; désinstallation.
# Dépendances : bash, python3, python3-yaml, jq, openssl, zstd, curl, podman,
# systemd, nft, postgresql-16, node et webui/node_modules (root).

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

[[ "$(id -u)" -eq 0 ]] || { echo "b52-live : root requis" >&2; exit 2; }
for t in python3 jq openssl zstd tar curl podman systemctl nft ip node; do
	command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }
done
[[ -d /etc/postgresql/16/main ]] || { echo "PostgreSQL 16 absent" >&2; exit 2; }

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
# mock-oauth2-server 7.0.2 (NAV, licence MIT), index multi-architecture relevé le 2026-11-30.
IDP_IMAGE=${SCANORIA_IDP_IMAGE:-"ghcr.io/navikt/mock-oauth2-server@sha256:95966a61e512c003daa3c884623665c2bbf04f46f85ce97d7ee659384d804202"}
NET=scanoria-b52
IDP_IP=198.51.100.10
IDP_HOST=idp.exemple.test
IDP_PORT=8443
ISSUER="https://$IDP_HOST:$IDP_PORT/scanoria"
CLIENT=scanoria-console
REDIRECT="https://dtrack.analyse.exemple.test/static/oidc-callback.html"
IDP_NAME=scanoria-b52-idp
TMP=$(mktemp -d)
UNIT=scanoria-mod-dependency-track
cleanup() {
	systemctl stop "$UNIT.service" > /dev/null 2>&1 || true
	rm -f /etc/containers/systemd/"$UNIT"*
	systemctl daemon-reload || true
	podman volume rm --force "${UNIT}_data" > /dev/null 2>&1 || true
	podman secret rm "$UNIT-db-password" > /dev/null 2>&1 || true
	podman secret rm "$UNIT-truststore" > /dev/null 2>&1 || true
	podman rm -f "$IDP_NAME" > /dev/null 2>&1 || true
	podman network rm -f "$NET" > /dev/null 2>&1 || true
	nft delete table inet scanoria_svc_egress > /dev/null 2>&1 || true
	rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
echo "Machine : $(nproc) vCPU, $(awk '/MemTotal/ {printf "%d Mo", $2/1024}' /proc/meminfo) de RAM"

# --- 1a. Fournisseur OIDC réel en HTTPS ------------------------------------------------------
podman network create --subnet 198.51.100.0/24 --gateway 198.51.100.1 "$NET" > /dev/null
mkdir -p "$TMP/certs"
(
	cd "$TMP"
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Scanoria b52 AC de test" -keyout ca.key -out ca.pem > /dev/null 2>&1
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$IDP_HOST" -keyout idp.key -out idp.csr > /dev/null 2>&1
	printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$IDP_HOST" > idp.ext
	openssl x509 -req -in idp.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile idp.ext -out idp.pem > /dev/null 2>&1
	openssl pkcs12 -export -in idp.pem -inkey idp.key -name idp -passout pass:changeit -out certs/idp.p12
)
# Claims choisis par un paramètre « user » de la requête de jeton (requestMappings) :
# alice ∈ scanoria-admins, bob ∈ scanoria-lecteurs, eve ∈ un groupe inconnu.
mapping() { jq -nc --arg u "$1" --arg g "$2" --arg c "$CLIENT" \
	'{requestParam: "user", match: $u, claims: {sub: $u, preferred_username: $u, email: ($u + "@exemple.test"), groups: [$g], aud: [$c]}}'; }
jq -n --argjson a "$(mapping alice scanoria-admins)" --argjson b "$(mapping bob scanoria-lecteurs)" --argjson e "$(mapping eve autre-equipe)" \
	'{interactiveLogin: false,
	  httpServer: {type: "NettyWrapper", ssl: {keyPassword: "changeit", keystoreFile: "/certs/idp.p12", keystoreType: "PKCS12", keystorePassword: "changeit"}},
	  tokenCallbacks: [{issuerId: "scanoria", tokenExpiry: 600, requestMappings: [$a, $b, $e]}]}' > "$TMP/certs/config.json"
chmod 755 "$TMP/certs" && chmod 644 "$TMP/certs"/*
podman run -d --name "$IDP_NAME" --network "$NET" --ip "$IDP_IP" -e SERVER_PORT="$IDP_PORT" \
	-e JSON_CONFIG_PATH=/certs/config.json -v "$TMP/certs:/certs:ro" "$IDP_IMAGE" > /dev/null
idp() { curl -sS -m 20 --noproxy '*' --resolve "$IDP_HOST:$IDP_PORT:$IDP_IP" --cacert "$TMP/ca.pem" "$@"; }
for _ in $(seq 1 90); do
	idp -f -o "$TMP/disco.json" "$ISSUER/.well-known/openid-configuration" 2> /dev/null && break
	sleep 1
done
if [[ "$(jq -r .issuer "$TMP/disco.json" 2> /dev/null)" == "$ISSUER" ]]; then
	ok "fournisseur OIDC réel en HTTPS ($ISSUER, AC jetable)"
else
	ko "fournisseur OIDC injoignable"
	podman logs --tail 60 "$IDP_NAME" 2>&1 || true
	exit 1
fi

# Jetons réels : code d'autorisation (client public, sans secret) puis échange.
tokens() { # user → $TMP/tok-<user>.json
	local loc code
	loc=$(idp -o /dev/null -w '%{redirect_url}' -G "$ISSUER/authorize" --data-urlencode "client_id=$CLIENT" \
		--data-urlencode response_type=code --data-urlencode "redirect_uri=$REDIRECT" \
		--data-urlencode "scope=openid profile email groups" --data-urlencode state=b52 --data-urlencode nonce=b52)
	code=$(python3 -c 'import sys, urllib.parse as u; print(u.parse_qs(u.urlsplit(sys.argv[1]).query)["code"][0])' "$loc")
	idp -o "$TMP/tok-$1.json" "$ISSUER/token" --data-urlencode grant_type=authorization_code --data-urlencode "code=$code" \
		--data-urlencode "client_id=$CLIENT" --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "user=$1"
}

# --- 1b. Appliance de test et Dependency-Track réel --------------------------------------------
T="$TMP/root"
STUBS="$TMP/stubs"
REL="$TMP/rel/catalog-v1"
mkdir -p "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/run/scanoria" \
	"$T/etc/scanoria" "$T/etc/containers" "$T/opt/scanoria/current" "$T/proc" "$T/var/lib" "$T/usr/lib/scanoria" \
	"$T/etc/ssl/certs" "$STUBS" "$REL" /etc/containers/systemd
ln -s /etc/containers/systemd "$T/etc/containers/systemd"
ln -s /etc/postgresql "$T/etc/postgresql"
ln -s /sys "$T/sys"
ln -s /var/lib/containers "$T/var/lib/containers"
cp /etc/ssl/certs/ca-certificates.crt "$T/etc/ssl/certs/"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS" SCANORIA_TEST_HEALTH_TIMEOUT=900 SCANORIA_TEST_SSO_WAIT=90
echo 1.0.0 > "$T/opt/scanoria/current/VERSION"
cp /proc/meminfo "$T/proc/meminfo" && grep '^processor' /proc/cpuinfo > "$T/proc/cpuinfo"
echo '{"repo": "exemple/scanoria"}' > "$T/etc/scanoria/catalog.json"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
"$ROOT/src/rootfs/usr/sbin/scanoria-ca" init --fqdn analyse.exemple.test > /dev/null
openssl genpkey -algorithm ed25519 -out "$TMP/sign.key" 2> /dev/null
openssl pkey -in "$TMP/sign.key" -pubout -out "$T/etc/scanoria/update-pubkey.pem"
python3 -I "$ROOT/catalog/build.py" build --version 1 --out "$REL"
openssl pkeyutl -sign -inkey "$TMP/sign.key" -rawin -in "$REL/SHA256SUMS" -out "$REL/SHA256SUMS.sig"
echo '[{"tag_name": "catalog-v1", "name": "Catalogue Scanoria 1", "draft": false, "prerelease": false}]' > "$TMP/api.json"

for c in podman sysctl runuser nft ip; do ln -s "$(command -v "$c")" "$STUBS/$c"; done
cat > "$STUBS/systemctl" <<-EOF
	#!/bin/bash
	case " \$* " in *" nginx.service "*|*" scanoria-dns-check."*) exit 0 ;; esac
	exec $(command -v systemctl) "\$@"
EOF
CURL=$(command -v curl)
cat > "$STUBS/curl" <<-EOF
	#!/usr/bin/env python3
	import os, shutil, sys
	a = sys.argv[1:]
	url = a[-1]
	if url.startswith(("https://api.github.com/repos/exemple/", "https://github.com/exemple/")):
	    out = a[a.index("--output") + 1] if "--output" in a else None
	    wo = a[a.index("--write-out") + 1] if "--write-out" in a else ""
	    code, src = 404, None
	    if url == "https://api.github.com/repos/exemple/scanoria/releases?per_page=30":
	        code, src = 200, "$TMP/api.json"
	    elif url.startswith("https://github.com/exemple/scanoria/releases/download/"):
	        p = "$TMP/rel/" + url.split("/releases/download/", 1)[1]
	        if os.path.isfile(p):
	            code, src = 200, p
	    if out and src:
	        shutil.copyfile(src, out)
	    sys.stdout.write(wo.replace("%{http_code}", str(code)).replace("%{redirect_url}", ""))
	    sys.exit(0)
	os.execv("$CURL", ["curl"] + a)
EOF
# DNS de l'entreprise : idp.exemple.test → l'adresse du fournisseur (jamais l'appliance).
cat > "$STUBS/resolvectl" <<-EOF
	#!/bin/bash
	name=\${!#}; type=\${*: -2:1}
	if [[ "\$name" == "$IDP_HOST" && "\$type" == A ]]; then echo "$IDP_HOST IN A $IDP_IP  -- link: eth0"; exit 0; fi
	echo "\$name: resource record not found" >&2; exit 1
EOF
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
printf '#!/bin/bash\nexit 0\n' > "$STUBS/nginx"
chmod 0755 "$STUBS/systemctl" "$STUBS/curl" "$STUBS/resolvectl" "$STUBS/scanoria-state" "$STUBS/nginx"
systemctl start postgresql.service

R=""
hx() {
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	echo "--- $1 : $(jq -c '{code, message, output}' <<< "${R:-{\}}")"
	sed 's/^/     /' "$TMP/helper.err" | tail -n 40
}
code() { jq -r .code <<< "$R"; }
diag() {
	systemctl status "$UNIT.service" --no-pager -l 2>&1 | tail -n 20 || true
	podman logs --tail 80 "$UNIT" 2>&1 | grep -v -i "password\|secret\|token" || true
}
ver() { jq -r --arg id "$1" '[.modules[] | select(.id == $id)][0].version' "$REL/catalog-index.json"; }
SEC="$T/var/lib/scanoria/modules/dependency-track/secrets"
STATUS="$T/var/lib/scanoria/sso/status.json"
SSO_ETC="$T/etc/scanoria/sso/dependency-track"
NGX="$T/etc/nginx/scanoria-sso"
sso_state() { jq -r '.modules["dependency-track"] | "\(.state)/\(.reverted // false)"' "$STATUS" 2> /dev/null || echo absent; }

hx refresh-catalog '{}'
expect "refresh-catalog (index réel signé par la clé de test)" "$(code)" OK
echo "::group::Dependency-Track"
start=$SECONDS
hx install-modules "$(jq -cn --arg d "$(ver dependency-track)" '{modules: [{id: "dependency-track", version: $d, options: {}}], accept_licenses: []}')"
echo "durée de l'installation : $((SECONDS - start)) s"
[[ "$(code)" == OK ]] || diag
echo "::endgroup::"
expect "install dependency-track par le helper" "$(code)" OK
[[ "$(code)" == OK ]] || exit 1
PORT=$(jq -r '.modules["dependency-track"].host_port' "$T/var/lib/scanoria/modules/installed.json")
API="http://127.0.0.1:$PORT"
dt() { curl -s -m 30 --noproxy '*' "$@"; }
login() { dt -o "$TMP/login.out" -w '%{http_code}' --data-urlencode username=admin --data-urlencode "password=$(cat "$SEC/admin-password")" "$API/api/v1/user/login"; }
expect "avant SSO : OIDC indisponible" "$(dt "$API/api/v1/oidc/available")" false

# --- 2. Fournisseur en base et configure-service-sso -----------------------------------------
runuser -u postgres -- psql -X -q -tAc "SELECT 1 FROM pg_database WHERE datname = 'scanoria'" | grep -q 1 \
	|| runuser -u postgres -- createdb scanoria
PGPW=$(openssl rand -hex 16)
runuser -u postgres -- psql -X -q -v pw="$PGPW" > /dev/null <<< "ALTER USER postgres PASSWORD :'pw';"
(cd "$ROOT/webui" && NUXT_DATABASE_URL="postgres://postgres:$PGPW@127.0.0.1:5432/scanoria" node migrate.mjs > /dev/null)
ok "base scanoria migrée (migrations de la console)"
PROVIDER=$(python3 -c 'import uuid; print(uuid.uuid4())')
psql_s() { runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d scanoria "$@"; }
psql_s -v id="$PROVIDER" -v issuer="$ISSUER" -v client="$CLIENT" -v ca="$(cat "$TMP/ca.pem")" > /dev/null <<-'SQL'
	INSERT INTO auth_providers (id, kind, name, config, group_roles, enabled)
	VALUES (:'id', 'oidc', 'entreprise',
	        jsonb_build_object('issuer', :'issuer', 'client_id', :'client', 'groups_claim', 'groups', 'ca', :'ca'),
	        '[{"group": "scanoria-admins", "role": "admin"}, {"group": "scanoria-lecteurs", "role": "viewer"}]', true);
	INSERT INTO appliance_settings (key, value) VALUES ('sso.modules', '{"dependency-track": {"enabled": true, "client_id": null, "declined": false}}')
	ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
SQL
ok "fournisseur OIDC public enregistré (groupes → rôles, AC jointe)"

echo "::group::configure-service-sso"
start=$SECONDS
hx configure-service-sso '{"module_id": "dependency-track"}'
echo "durée de l'activation : $((SECONDS - start)) s"
[[ "$(code)" == OK ]] || diag
echo "::endgroup::"
expect "configure-service-sso : activé" "$(code)" OK
expect "état publié : actif" "$(sso_state)" active/false
expect "OIDC disponible côté API (découverte joignable depuis le conteneur)" "$(dt "$API/api/v1/oidc/available")" true
expect "fichier d'environnement 0600" "$(stat -c %a "$SSO_ETC/env")" 600
grep -q '^ALPINE_OIDC_TEAM_SYNCHRONIZATION=true$' "$SSO_ETC/env" && ok "synchronisation des équipes activée" || ko "synchronisation des équipes"
grep -qi 'secret' "$SSO_ETC/env" && ko "un secret figure dans l'environnement" || ok "aucun secret client dans l'environnement (client public)"
expect "émetteur épinglé" "$(jq -c .addresses "$SSO_ETC/applied.json")" "[\"$IDP_IP\"]"
expect "nom de l'émetteur résolu dans le conteneur" "$(podman exec "$UNIT" getent hosts "$IDP_HOST" | awk '{print $1}')" "$IDP_IP"
expect "AC du fournisseur dans le magasin Java" \
	"$(podman exec "$UNIT" keytool -list -cacerts -storepass changeit -alias scanoria-idp-ca > /dev/null 2>&1 && echo oui || echo non)" oui
nft list table inet scanoria_svc_egress 2> /dev/null | grep -q "$IDP_IP" && ok "nftables : sortie permise vers l'émetteur seul" || ko "nftables : règle vers l'émetteur absente"
expect "frontal : config.json (émetteur, client, flux code)" \
	"$(jq -r '[.OIDC_ISSUER, .OIDC_CLIENT_ID, .OIDC_FLOW] | join(" ")' "$NGX/dependency-track.config.json")" "$ISSUER $CLIENT code"
grep -q 'location = /static/config.json' "$NGX/dependency-track.inc" && ok "nginx : /static/config.json servi par l'appliance" || ko "nginx : inclusion"
# Aucun secret dans l'état publié ni dans le résultat.
for f in "$STATUS" "$SSO_ETC/applied.json"; do
	grep -q "$(cat "$SEC/admin-password")" "$f" && ko "mot de passe admin dans $(basename "$f")" || ok "aucun mot de passe dans $(basename "$f")"
done

# --- 3. Connexions réelles ------------------------------------------------------------------
expect "admin local : connexion acceptée (compte de secours)" "$(login)" 200
JWT=$(cat "$TMP/login.out")
AUTH="Authorization: Bearer $JWT"
teams=$(dt -H "$AUTH" "$API/api/v1/team")
expect "équipe de lecture : droits minimaux" \
	"$(jq -r '.[] | select(.name == "Scanoria (lecture)") | [.permissions[].name] | sort | join(",")' <<< "$teams")" "VIEW_PORTFOLIO,VIEW_VULNERABILITY"
expect "groupes OIDC posés" "$(dt -H "$AUTH" "$API/api/v1/oidc/group" | jq -r '[.[].name] | sort | join(",")')" "scanoria-admins,scanoria-lecteurs"
oidc_login() { # user → code HTTP ; JWT dans $TMP/jwt-<user>
	tokens "$1"
	dt -o "$TMP/jwt-$1" -w '%{http_code}' --data-urlencode "idToken=$(jq -r .id_token "$TMP/tok-$1.json")" \
		--data-urlencode "accessToken=$(jq -r .access_token "$TMP/tok-$1.json")" "$API/api/v1/user/oidc/login"
}
as() { dt -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(cat "$TMP/jwt-$1")" "$API/api/v1/$2"; }
expect "alice (scanoria-admins) : connexion OIDC" "$(oidc_login alice)" 200
expect "alice : administration des équipes (Administrators)" "$(as alice team)" 200
expect "bob (scanoria-lecteurs) : connexion OIDC" "$(oidc_login bob)" 200
expect "bob : portefeuille lisible" "$(as bob project)" 200
expect "bob : jamais l'administration" "$(as bob team)" 403
c=$(oidc_login eve)
if [[ "$c" != 200 ]]; then ok "eve (groupe inconnu) : connexion refusée ($c)"
else expect "eve (groupe inconnu) : aucun droit" "$(as eve project)" 403; fi
expect "utilisateurs OIDC : équipes synchronisées" \
	"$(dt -H "$AUTH" "$API/api/v1/user/oidc" | jq -r '[.[] | "\(.username)=\([.teams[]?.name] | sort | join("+"))"] | sort | join(" ")')" \
	"alice=Administrators bob=Scanoria (lecture) eve="
hx reset-service-admin '{"id": "dependency-track"}'
expect "reset-service-admin, SSO actif" "$(code)" OK
expect "admin local : nouveau mot de passe accepté" "$(login)" 200
JWT=$(cat "$TMP/login.out")
AUTH="Authorization: Bearer $JWT"
hx configure-service-sso '{"module_id": "dependency-track"}'
expect "demande rejouée sans changement : idempotente" "$(code)" OK

# --- 4. Émetteur cassé : retour arrière -------------------------------------------------------
before=$(sha256sum "$SSO_ETC/env" | cut -d' ' -f1)
psql_s -v id="$PROVIDER" -v issuer="https://$IDP_HOST:$((IDP_PORT + 1))/scanoria" > /dev/null <<-'SQL'
	UPDATE auth_providers SET config = config || jsonb_build_object('issuer', :'issuer'), updated_at = now() WHERE id = :'id';
SQL
SCANORIA_TEST_SSO_WAIT=20 hx configure-service-sso '{"module_id": "dependency-track"}'
[[ "$(code)" == E_SSO_* ]] && ok "émetteur injoignable : refusé ($(code))" || ko "émetteur injoignable : code $(code)"
expect "retour arrière signalé" "$(jq -r '.output.rolled_back' <<< "$R")" true
expect "configuration précédente remise" "$(sha256sum "$SSO_ETC/env" | cut -d' ' -f1)" "$before"
expect "après retour arrière : OIDC de nouveau disponible" "$(dt "$API/api/v1/oidc/available")" true
expect "après retour arrière : admin local accepté" "$(login)" 200
expect "après retour arrière : alice se connecte" "$(oidc_login alice)" 200
psql_s -v id="$PROVIDER" -v issuer="$ISSUER" > /dev/null <<-'SQL'
	UPDATE auth_providers SET config = config || jsonb_build_object('issuer', :'issuer'), updated_at = now() WHERE id = :'id';
SQL

# --- 5. Fournisseur retiré : comptes locaux, signalé ; désinstallation -----------------------
psql_s -v id="$PROVIDER" > /dev/null <<< "DELETE FROM auth_providers WHERE id = :'id';"
hx configure-service-sso '{"module_id": "dependency-track"}'
expect "fournisseur retiré : désactivation" "$(code)" OK
expect "état publié : désactivé, retour signalé" "$(sso_state)" disabled/true
expect "raison publiée" "$(jq -r '.modules["dependency-track"].reason' "$STATUS")" provider-removed
expect "OIDC indisponible côté API" "$(dt "$API/api/v1/oidc/available")" false
[[ ! -e "$SSO_ETC/env" && ! -e "$NGX/dependency-track.inc" ]] && ok "fichiers SSO retirés" || ko "fichiers SSO restants"
nft list table inet scanoria_svc_egress 2> /dev/null | grep -q "$IDP_IP" && ko "nftables : règle vers l'émetteur restante" || ok "nftables : sortie vers l'émetteur refermée"
expect "admin local : connexion acceptée" "$(login)" 200
JWT=$(cat "$TMP/login.out")
expect "groupes OIDC gérés retirés" "$(dt -H "Authorization: Bearer $JWT" "$API/api/v1/oidc/group" | jq 'length')" 0

hx uninstall-module '{"id": "dependency-track", "keep_data": false}'
expect "désinstallation sans conservation" "$(code)" OK
[[ ! -e "$SSO_ETC" ]] && ok "état SSO du module oublié" || ko "état SSO restant"

echo
echo "b52-live : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
