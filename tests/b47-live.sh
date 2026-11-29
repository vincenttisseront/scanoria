#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b47-live — registres surveillés (H10) et DefectDojo de la 0.10 (chantier B)
# sur une appliance neuve (job CI registry-live, machine de test root
# jetable). Le helper et le runner tournent en mode test sur une racine
# temporaire, mais podman, systemd (Quadlet), PostgreSQL 16, les images et
# les bases sont les vrais ; rien n'est pré-rempli :
#   1. base de la console migrée (scanoria), clé de la console ;
#   2. DefectDojo réel installé par le helper depuis l'index réel du dépôt :
#      trois conteneurs (nginx, uwsgi, celery), aucun Redis, base PostgreSQL
#      mod_defectdojo, mise en service (jeton d'API chiffré dans la base de la
#      console) ; export d'une analyse relu par l'API de DefectDojo
#      (tests/integration/dojo-live) ; réinitialisation du mot de passe admin ;
#   3. vrai registre OCI (image registry, TLS par une AC jetable) et image
#      piégée (paquet npm vulnérable, faux secret généré) poussée par podman ;
#      Trivy, Grype et Syft installés par le helper (bases réelles) ;
#   4. la console découvre le registre, rattache l'image au projet par son
#      étiquette OCI source et dépose l'archive par empreinte
#      (tests/integration/registry-live, phase discover) ; le runner analyse
#      l'archive sans réseau et sans jamais lancer l'image ; la console ingère
#      le SBOM et re-corrèle l'image (phase ingest) ;
#   5. désinstallation de DefectDojo sans conservation : unités, volumes,
#      base et jeton retirés.
# Dépendances : bash, python3, python3-yaml, jq, openssl, zstd, tar, curl,
# podman, systemd, postgresql-16, node et webui/node_modules (root).

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

[[ "$(id -u)" -eq 0 ]] || { echo "b47-live : root requis" >&2; exit 2; }
for t in python3 jq openssl zstd tar curl podman systemctl systemd-run node nft runuser; do
	command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }
done
[[ -d /etc/postgresql/16/main ]] || { echo "PostgreSQL 16 absent" >&2; exit 2; }

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
RUNNER="$ROOT/src/rootfs/usr/sbin/scanoria-runner"
TMP=$(mktemp -d)
UNIT=scanoria-mod-defectdojo
REGISTRY_IMAGE="docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e" # 3.0.0
RHOST=registre.exemple.test
RPORT=5443
HOSTS_MARK="# b47-live"
PGPW="b47-live-$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')"
cleanup() {
	podman rm --force b47-registry > /dev/null 2>&1 || true
	podman rmi --force "$RHOST:$RPORT/equipe/piege:v1" > /dev/null 2>&1 || true
	for s in "" _uwsgi _celery; do systemctl stop "$UNIT$s.service" > /dev/null 2>&1 || true; done
	rm -f /etc/containers/systemd/"$UNIT"*
	systemctl daemon-reload || true
	for v in media broker; do podman volume rm --force "${UNIT}_$v" > /dev/null 2>&1 || true; done
	for s in db-password secret-key credential-key admin-password; do podman secret rm "$UNIT-$s" > /dev/null 2>&1 || true; done
	sed -i "/$HOSTS_MARK\$/d" /etc/hosts || true
	rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
echo "Machine : $(nproc) vCPU, $(awk '/MemTotal/ {printf "%d Mo", $2/1024}' /proc/meminfo) de RAM, $(df -h --output=avail / | tail -n 1) libres"

# --- Appliance de test --------------------------------------------------------------------
T="$TMP/root"
STUBS="$TMP/stubs"
REL="$TMP/rel/catalog-v1"
mkdir -p "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/var/lib/scanoria/uploads" "$T/run/scanoria" \
	"$T/etc/scanoria" "$T/etc/containers" "$T/opt/scanoria/current" "$T/proc" "$T/var/lib" "$T/usr/lib/scanoria" \
	"$T/etc/ssl/certs" "$T/var/lib/scanoria/console" "$T/var/lib/scanoria/images" "$STUBS" "$REL" /etc/containers/systemd
ln -s /etc/containers/systemd "$T/etc/containers/systemd"
ln -s /etc/postgresql "$T/etc/postgresql"
ln -s /sys "$T/sys"
ln -s /var/lib/containers "$T/var/lib/containers"
cp /etc/ssl/certs/ca-certificates.crt "$T/etc/ssl/certs/"
cp -R "$ROOT/src/rootfs/usr/lib/scanoria/scan-tools" "$T/usr/lib/scanoria/"
chmod -R a+rX,go-w "$T/usr"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS" SCANORIA_TEST_HEALTH_TIMEOUT=1200
echo 0.10.0 > "$T/opt/scanoria/current/VERSION"
cp /proc/meminfo "$T/proc/meminfo" && grep '^processor' /proc/cpuinfo > "$T/proc/cpuinfo"
echo '{"repo": "exemple/scanoria"}' > "$T/etc/scanoria/catalog.json"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
"$ROOT/src/rootfs/usr/sbin/scanoria-ca" init --fqdn analyse.exemple.test > /dev/null
openssl genpkey -algorithm ed25519 -out "$TMP/sign.key" 2> /dev/null
openssl pkey -in "$TMP/sign.key" -pubout -out "$T/etc/scanoria/update-pubkey.pem"
python3 -I "$ROOT/catalog/build.py" build --version 1 --out "$REL"
openssl pkeyutl -sign -inkey "$TMP/sign.key" -rawin -in "$REL/SHA256SUMS" -out "$REL/SHA256SUMS.sig"
echo '[{"tag_name": "catalog-v1", "name": "Catalogue Scanoria 1", "draft": false, "prerelease": false}]' > "$TMP/api.json"

for c in podman sysctl runuser nft node; do ln -s "$(command -v "$c")" "$STUBS/$c"; done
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
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
printf '#!/bin/bash\nexit 0\n' > "$STUBS/nginx"
chmod 0755 "$STUBS/systemctl" "$STUBS/curl" "$STUBS/scanoria-state" "$STUBS/nginx"

hx() {
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	echo "--- $1 : $(jq -c '{code, message}' <<< "${R:-{\}}")"
	sed 's/^/     /' "$TMP/helper.err" | tail -n 40
}
code() { jq -r .code <<< "$R"; }
STATE="$T/var/lib/scanoria/modules/state.json"
SEC="$T/var/lib/scanoria/modules/defectdojo/secrets"
ver() { jq -r --arg id "$1" '[.modules[] | select(.id == $id)][0].version' "$REL/catalog-index.json"; }
mstate() { jq -r --arg id "$1" '[.modules[] | select(.id == $id)][0] | if . == null then "absent" else .status + "/" + (.enabled|tostring) end' "$STATE"; }
psqlc() { runuser -u postgres -- psql -X -A -t -d "${2:-postgres}" -c "$1"; }
diag() {
	for s in "" _uwsgi _celery; do
		systemctl status "$UNIT$s.service" --no-pager -l 2>&1 | tail -n 15 || true
		podman logs --tail 60 "$UNIT$s" 2>&1 || true
	done
}

# --- 1. Base de la console -------------------------------------------------------------------
systemctl start postgresql.service
runuser -u postgres -- psql -X -q -c "ALTER USER postgres PASSWORD '$PGPW'" > /dev/null
psqlc "SELECT 1 FROM pg_database WHERE datname = 'scanoria'" | grep -q 1 || runuser -u postgres -- createdb scanoria
DBURL="postgres://postgres:$PGPW@127.0.0.1:5432/scanoria"
(cd "$ROOT/webui" && NUXT_DATABASE_URL="$DBURL" node migrate.mjs > /dev/null) && ok "base scanoria migrée" || { ko "migrations"; exit 1; }
KEY="$T/var/lib/scanoria/console/secret.key"
head -c 32 /dev/urandom > "$KEY"
chmod 0600 "$KEY"
hx refresh-catalog '{}'
expect "refresh-catalog (index réel signé par la clé de test)" "$(code)" OK
expect "defectdojo au catalogue" "$(ver defectdojo)" "$(python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["version"])' "$ROOT/modules/defectdojo/module.yaml")"

# --- 2. DefectDojo réel ----------------------------------------------------------------------
echo "::group::DefectDojo"
start=$SECONDS
hx install-modules "$(jq -cn --arg d "$(ver defectdojo)" '{modules: [{id: "defectdojo", version: $d, options: {}}], accept_licenses: []}')"
echo "durée de l'installation de DefectDojo : $((SECONDS - start)) s"
podman stats --no-stream --format '{{.Name}} {{.MemUsage}}' 2> /dev/null | grep defectdojo || true
[[ "$(code)" == OK ]] || diag
echo "::endgroup::"
expect "install defectdojo par le helper" "$(code)" OK
expect "defectdojo sain et activé" "$(mstate defectdojo)" healthy/true
for s in "" _uwsgi _celery; do expect "unité $UNIT$s active" "$(systemctl is-active "$UNIT$s.service")" active; done
expect "aucun Redis ni Valkey" "$(podman ps --format '{{.Image}}' | grep -ciE 'redis|valkey' || true)" 0
expect "uwsgi et celery sans port publié" "$(podman port "${UNIT}_uwsgi" | wc -l)/$(podman port "${UNIT}_celery" | wc -l)" 0/0
expect "base PostgreSQL du module" "$(psqlc "SELECT count(*) FROM pg_database WHERE datname = 'mod_defectdojo'")" 1
expect "fichiers de secrets 0600" "$(stat -c %a "$SEC"/* | sort -u)" 600
expect "jeton dojo-token rangé dans la base de la console" \
	"$(psqlc "SELECT count(*) FROM credentials c JOIN appliance_settings s ON s.value #>> '{}' = c.id::text WHERE s.key = 'defectdojo.credential_id' AND c.kind = 'dojo-token'" scanoria)" 1
PORT=$(jq -r '.modules.defectdojo.host_port' "$T/var/lib/scanoria/modules/installed.json")
API="http://127.0.0.1:$PORT"
tok() { curl -s -o "$TMP/tok.out" -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-Proto: https' \
	--data "$(jq -cn --arg p "$1" '{username: "admin", password: $p}')" "$API/api/v2/api-token-auth/"; }
expect "admin : mot de passe de l'appliance accepté" "$(tok "$(cat "$SEC/admin-password")")" 200
expect "admin : mauvais mot de passe refusé" "$(tok "pas-le-bon-mot-de-passe")" 400
tok "$(cat "$SEC/admin-password")" > /dev/null
TOKEN=$(jq -r .token "$TMP/tok.out")
if (cd "$ROOT/webui" && SCANORIA_B47_DB="$DBURL" SCANORIA_B47_DOJO_PORT="$PORT" NUXT_SECRET_KEY_FILE="$KEY" \
	node_modules/.bin/vitest run --project server tests/integration/dojo-live.test.ts); then
	ok "console : export d'une analyse relu dans DefectDojo (produit, engagement, résultats, aucun secret)"
else
	ko "console : export vers DefectDojo"
	for s in _uwsgi _celery; do echo "== $UNIT$s"; podman logs --tail 80 "$UNIT$s" 2>&1 | grep -viE 'password|token|secret' || true; done
fi
OLDPW=$(cat "$SEC/admin-password")
hx reset-service-admin '{"id": "defectdojo"}'
expect "reset-service-admin : nouveau mot de passe" "$(code)" OK
expect "ancien mot de passe refusé" "$(tok "$OLDPW")" 400
expect "nouveau mot de passe accepté" "$(tok "$(cat "$SEC/admin-password")")" 200
expect "jeton d'API inchangé" "$(jq -r .token "$TMP/tok.out")" "$TOKEN"

# --- 3. Registre OCI réel, image piégée, scanners -------------------------------------------
printf '127.0.0.1 %s %s\n' "$RHOST" "$HOSTS_MARK" >> /etc/hosts
mkdir -p "$TMP/certs" "$TMP/certd/$RHOST:$RPORT" "$TMP/piege/app/node_modules/minimist"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=b47 AC" -keyout "$TMP/ca.key" -out "$TMP/ca.pem" 2> /dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$RHOST" -keyout "$TMP/certs/srv.key" -out "$TMP/srv.csr" 2> /dev/null
printf 'subjectAltName=DNS:%s\n' "$RHOST" > "$TMP/san.ext"
openssl x509 -req -in "$TMP/srv.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" -CAcreateserial -days 1 -extfile "$TMP/san.ext" -out "$TMP/certs/srv.pem" 2> /dev/null
chmod 0644 "$TMP/certs/"*
cp "$TMP/ca.pem" "$TMP/certd/$RHOST:$RPORT/ca.crt"
podman pull --quiet "$REGISTRY_IMAGE" > /dev/null && ok "image registry tirée par empreinte" || { ko "image registry"; exit 1; }
podman run -d --name b47-registry -p "127.0.0.1:$RPORT:5000" -v "$TMP/certs:/certs:ro" \
	-e REGISTRY_HTTP_TLS_CERTIFICATE=/certs/srv.pem -e REGISTRY_HTTP_TLS_KEY=/certs/srv.key "$REGISTRY_IMAGE" > /dev/null
for _ in $(seq 60); do curl -s --cacert "$TMP/ca.pem" "https://$RHOST:$RPORT/v2/" > /dev/null && break; sleep 1; done
expect "registre OCI en TLS" "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$TMP/ca.pem" "https://$RHOST:$RPORT/v2/")" 200
# Image piégée : paquet npm vulnérable (minimist 1.2.5) et faux secret généré ici.
cp "$ROOT/modules/grype/testbed/package.json" "$TMP/piege/app/package.json"
printf '{"name": "minimist", "version": "1.2.5", "main": "index.js", "license": "MIT"}\n' > "$TMP/piege/app/node_modules/minimist/package.json"
FAKE_KEY="AKIA$(python3 -c 'import secrets, string; print("".join(secrets.choice(string.ascii_uppercase + "234567") for _ in range(16)))')"
[[ ${#FAKE_KEY} -eq 20 ]] || { ko "faux secret de 20 caractères"; exit 1; }
printf 'aws_access_key_id = %s\n' "$FAKE_KEY" > "$TMP/piege/app/config.ini"
printf 'FROM scratch\nCOPY app /app\nLABEL org.opencontainers.image.source="https://forge.exemple.test/equipe/piege"\n' > "$TMP/piege/Containerfile"
podman build --quiet -t "$RHOST:$RPORT/equipe/piege:v1" "$TMP/piege" > /dev/null && \
	podman push --quiet --cert-dir "$TMP/certd/$RHOST:$RPORT" "$RHOST:$RPORT/equipe/piege:v1" \
	&& ok "image piégée poussée dans le registre" || ko "image piégée"
podman rmi --force "$RHOST:$RPORT/equipe/piege:v1" > /dev/null 2>&1 || true

echo "::group::Trivy, Grype, Syft"
hx install-modules "$(jq -cn --arg t "$(ver trivy)" --arg g "$(ver grype)" --arg s "$(ver syft)" \
	'{modules: [{id: "trivy", version: $t, options: {}}, {id: "grype", version: $g, options: {}}, {id: "syft", version: $s, options: {}}], accept_licenses: []}')"
echo "::endgroup::"
expect "install trivy + grype + syft par le helper" "$(code)" OK
for id in trivy grype syft; do expect "$id sain et activé" "$(mstate "$id")" healthy/true; done

# --- 4. Découverte, analyse par empreinte, ingestion, re-corrélation ------------------------
live() { # phase [variables…]
	local phase=$1
	shift
	(cd "$ROOT/webui" && env SCANORIA_B47_PHASE="$phase" SCANORIA_B47_DB="$DBURL" SCANORIA_B47_DIR="$TMP" \
		SCANORIA_B47_REGISTRY="https://$RHOST:$RPORT" SCANORIA_B47_CA="$TMP/ca.pem" SCANORIA_B47_IMAGES="$T/var/lib/scanoria/images" \
		NUXT_SECRET_KEY_FILE="$KEY" "$@" node_modules/.bin/vitest run --project server tests/integration/registry-live.test.ts)
}
live discover && ok "console : registre découvert, image rattachée, archive déposée, analyse en file" || ko "console : découverte"
STAGE=$(cat "$TMP/stage.json" 2> /dev/null || echo '{}')
SID=$(jq -r .stage_id <<< "$STAGE")
DIGEST=$(jq -r .digest <<< "$STAGE")
[[ -s "$T/var/lib/scanoria/images/$SID/image.tar" ]] && ok "archive OCI de l'image déposée par empreinte" || ko "archive absente"
SCANS="$T/var/lib/scanoria/scans"
id=$(python3 -c 'import uuid; print(uuid.uuid4())')
mkdir -p "$SCANS/jobs/incoming"
jq -cn --arg id "$id" --arg sid "$(jq -r .scan_id <<< "$STAGE")" --arg pr "$(jq -r .project_id <<< "$STAGE")" --arg st "$SID" --arg d "$DIGEST" \
	--arg t "$(ver trivy)" --arg g "$(ver grype)" --arg s "$(ver syft)" '
	{schema: 1, id: $id, scan_id: $sid, project_id: $pr, created_at: "2026-11-29T10:00:00Z",
	 source: {kind: "image", stage_id: $st, digest: $d},
	 modules: [{id: "trivy", version: $t}, {id: "grype", version: $g}, {id: "syft", version: $s}]}' > "$SCANS/jobs/incoming/$id.json"
chmod 0600 "$SCANS/jobs/incoming/$id.json"
before=$(podman ps -a --format '{{.Image}}' | grep -c 'equipe/piege' || true)
start=$SECONDS
"$RUNNER" --once 2> "$TMP/runner.err" || { echo "runner : code $?"; tail -n 30 "$TMP/runner.err"; }
echo "durée de l'analyse de l'image : $((SECONDS - start)) s"
RES="$SCANS/results/$id"
R=$(cat "$RES/result.json" 2> /dev/null || echo '{}')
expect "analyse : statut ok" "$(jq -r .status <<< "$R")" ok
expect "analyse : source image" "$(jq -r .source.kind <<< "$R")" image
expect "analyse : trois modules réussis" "$(jq -r '[.modules[] | .id + "=" + .status] | sort | join(" ")' <<< "$R")" "grype=ok syft=ok trivy=ok"
[[ "$(jq -r '[.modules[].status] | unique | join(",")' <<< "$R")" == ok ]] || { jq -c '.modules[] | {id, status, error}' <<< "$R"; for f in "$RES"/*/module.log; do echo "== $f"; tail -n 20 "$f"; done; }
out() { echo "$RES/$(jq -r --arg m "$1" --arg k "$2" '.modules[] | select(.id == $m) | .outputs[$k]' <<< "$R")"; }
jq -e '[.runs[].results[].ruleId] | index("CVE-2021-44906") != null' "$(out trivy sarif)" > /dev/null \
	&& ok "Trivy : CVE de minimist trouvée dans l'image, hors ligne" || { ko "Trivy : vulnérabilité non trouvée"; jq -c '[.runs[].results[].ruleId]' "$(out trivy sarif)" || true; }
jq -e '[.runs[].results[].ruleId] | map(test("aws-access-key-id")) | any' "$(out trivy sarif)" > /dev/null \
	&& ok "Trivy : faux secret trouvé dans l'image" || ko "Trivy : secret non trouvé"
jq -e '[.runs[].results[].ruleId] | map(test("GHSA-xvch-5gv4-984h")) | any' "$(out grype sarif)" > /dev/null \
	&& ok "Grype : vulnérabilité de minimist trouvée dans l'image" || { ko "Grype : vulnérabilité non trouvée"; jq -c '[.runs[].results[].ruleId]' "$(out grype sarif)" || true; }
expect "Syft : minimist 1.2.5 dans le SBOM de l'image" "$(jq -r '[.components[] | select(.name == "minimist") | .version] | first' "$(out syft cyclonedx)")" 1.2.5
grep -rqF -- "$FAKE_KEY" "$RES" && ko "valeur du faux secret dans les résultats" || ok "valeur du faux secret absente des résultats et des journaux"
expect "image jamais lancée" "$(podman ps -a --format '{{.Image}}' | grep -c 'equipe/piege' || true)" "$before"
expect "aucun conteneur d'analyse laissé" "$(podman ps -a --format '{{.Names}}' | grep -c '^scanoria-scan-' || true)" 0
live ingest SCANORIA_B47_RESULT="$RES" && ok "console : SBOM de l'image ingéré, empreinte notée, image re-corrélée" || ko "console : ingestion et re-corrélation"

# --- 5. Désinstallation de DefectDojo --------------------------------------------------------
hx uninstall-module '{"id": "defectdojo", "keep_data": false}'
expect "désinstallation de DefectDojo" "$(code)" OK
expect "unités, volumes et base retirés" \
	"$(find /etc/containers/systemd -name "$UNIT*" | wc -l)/$(podman volume exists "${UNIT}_media" && echo volume || echo -)/$(psqlc "SELECT count(*) FROM pg_database WHERE datname = 'mod_defectdojo'")" "0/-/0"
expect "jeton dojo-token retiré de la base de la console" "$(psqlc "SELECT count(*) FROM credentials WHERE kind = 'dojo-token'" scanoria)" 0

echo
echo "b47-live : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
