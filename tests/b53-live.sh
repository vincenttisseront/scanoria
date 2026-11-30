#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b53-live — sauvegardes globales (1.0, chantier C, CLAUDE.md § 10, contrat 57)
# sur une machine de test root jetable (job CI backup-live). Le helper tourne en
# mode test sur une racine temporaire, mais PostgreSQL 16 (base de la console
# migrée), podman, systemd (Quadlet), nftables, le montage cifs du noyau,
# crypt.mjs, zstd et les serveurs de stockage sont les vrais :
#   - un module « service » réel (base mod_web et volume) installé par le helper ;
#   - un vrai serveur SMB 3 (Samba) et un vrai serveur S3 en HTTPS (versitygw,
#     AC jetable) en conteneurs, sur un réseau podman en plage de documentation ;
# Cas :
#   1. essai des trois destinations (locale, SMB, S3) : épinglage, table
#      nftables réellement chargée et appliquée (le compte de sauvegarde ne
#      joint que le serveur S3) ;
#   2. sauvegarde planifiée vers les trois destinations : même archive chiffrée
#      partout, aucun marqueur en clair, ni clé de sauvegarde, ni clé de la
#      console, ni mot de passe dans une destination ; déchiffrement
#      indépendant (crypt.mjs, zstd, tar) et manifeste ;
#   3. vérification depuis S3 et SMB (vraie restauration d'essai dans une base
#      jetable) ; archive altérée (locale) et tronquée (SMB) détectées ;
#   4. restauration confirmée avec santé en échec : retour arrière, état intact ;
#   5. restauration complète : base de la console, clé, module (base et volume)
#      depuis l'archive seule ; historique réconcilié, archives plus récentes
#      retrouvées par l'essai suivant ;
#   6. rétention par nombre sur le partage SMB, jamais la dernière ;
#   7. destination supprimée : épinglage et règle retirés.
# Limites du mode test : la santé de la console et scanoria-selftest sont des
# bouchons (aucune console ne tourne) ; le client S3 tourne en root (en
# production : compte scanoria-backup, contrôlé ici par nftables avec setpriv).
# Images de test (jamais livrées), épinglées par empreinte, relevées le 2026-11-30 :
#   crazymax/samba 4.23.8 (MIT), versity/versitygw v1.10.0 (Apache-2.0),
#   nginxinc/nginx-unprivileged 1.29-alpine (BSD-2-Clause).
# Dépendances : bash, python3, jq, openssl, curl, podman, systemd, nftables,
# cifs-utils, zstd, tar, node et webui/node_modules, postgresql-16 (root).

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

[[ "$(id -u)" -eq 0 ]] || { echo "b53-live : root requis" >&2; exit 2; }
for t in python3 jq openssl curl podman systemctl nft node zstd tar runuser setpriv mount.cifs; do
	command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }
done
[[ -d /etc/postgresql/16/main ]] || { echo "PostgreSQL 16 absent" >&2; exit 2; }

WEB_IMAGE="mirror.gcr.io/nginxinc/nginx-unprivileged@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6"
SMB_IMAGE="docker.io/crazymax/samba@sha256:b37f7af97c773eddb593537f64da6389e5ee6695bcecf44f3ba1a8a6bcf34125"
S3_IMAGE="docker.io/versity/versitygw@sha256:89cad13cc981986ee284cbafea4613f9533ce6fd5f37a2c96c4c4fb8adb3a316"
NET=b53net
SMB_IP=198.51.100.10
S3_IP=198.51.100.11
S3_PORT=9443
BACKUP_UID=64992

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
CRYPT="$ROOT/src/rootfs/usr/lib/scanoria/backup/crypt.mjs"
TMP=$(mktemp -d)
cleanup() {
	set +e
	umount -l "$TMP"/root/run/scanoria/backup/* > /dev/null 2>&1
	podman rm --force b53-smb b53-s3 > /dev/null 2>&1
	podman network rm --force "$NET" > /dev/null 2>&1
	nft delete table inet scanoria_backup > /dev/null 2>&1
	systemctl stop scanoria-mod-web.service > /dev/null 2>&1
	rm -f /etc/containers/systemd/scanoria-mod-web*
	systemctl daemon-reload
	podman volume rm --force scanoria-mod-web_html > /dev/null 2>&1
	podman secret rm scanoria-mod-web-db-password scanoria-mod-web-admin-password > /dev/null 2>&1
	rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
rnd() { python3 -c 'import secrets,sys; print(secrets.token_hex(int(sys.argv[1])), end="")' "$1"; }
uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }

# --- Appliance de test --------------------------------------------------------------------
T="$TMP/root"
STUBS="$TMP/stubs"
REL="$TMP/rel/catalog-v1"
mkdir -p "$T"/var/lib/scanoria/{requests/{tmp,incoming,work,done,failed},console} "$T/run/scanoria" "$T/etc/scanoria" \
	"$T/etc/containers" "$T/opt/scanoria/current" "$T/proc" "$T/var/lib" "$STUBS" "$REL" /etc/containers/systemd
ln -s /etc/containers/systemd "$T/etc/containers/systemd"
ln -s /etc/postgresql "$T/etc/postgresql"
ln -s /sys "$T/sys"
ln -s /var/lib/containers "$T/var/lib/containers"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS" SCANORIA_TEST_HEALTH_TIMEOUT=120 SCANORIA_TEST_BACKUP_UID="$BACKUP_UID"
echo 1.0.0 > "$T/opt/scanoria/current/VERSION"
cp /proc/meminfo "$T/proc/meminfo" && grep '^processor' /proc/cpuinfo > "$T/proc/cpuinfo"
echo '{"repo": "exemple/scanoria"}' > "$T/etc/scanoria/catalog.json"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
"$ROOT/src/rootfs/usr/sbin/scanoria-ca" init --fqdn analyse.exemple.test > /dev/null
openssl genpkey -algorithm ed25519 -out "$TMP/sign.key" 2> /dev/null
openssl pkey -in "$TMP/sign.key" -pubout -out "$T/etc/scanoria/update-pubkey.pem"

# Vrais outils ; systemctl réel sauf pour nginx, la vérification DNS et les services
# de la console (aucune console ne tourne ici) ; curl réel sauf pour la release du
# catalogue (servie depuis le disque) et la santé de la console (fichier témoin).
for c in podman sysctl runuser nft node ip mount umount; do ln -s "$(command -v "$c")" "$STUBS/$c"; done
cat > "$STUBS/systemctl" <<-EOF
	#!/bin/bash
	case " \$* " in *" nginx.service "*|*" scanoria-dns-check."*|*" scanoria-console.service "*|*" scanoria-worker.service "*|*" scanoria-ai.service "*) exit 0 ;; esac
	exec $(command -v systemctl) "\$@"
EOF
cat > "$STUBS/curl" <<-EOF
	#!/usr/bin/env python3
	import json, os, shutil, sys
	a = sys.argv[1:]
	url = a[-1]
	if url == "http://127.0.0.1:3000/api/health":
	    ok = not os.path.exists("$TMP/unhealthy")
	    v = open("$T/opt/scanoria/current/VERSION").read().strip()
	    print(json.dumps({"status": "ok" if ok else "down", "version": v}))
	    sys.exit(0)
	if url.startswith("http://127.0.0.1:"):
	    os.execv("$(command -v curl)", ["curl"] + a)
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
EOF
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
printf '#!/bin/bash\nexit 0\n' > "$STUBS/nginx"
printf '#!/bin/bash\necho "{\\"checks\\": []}"\nexit 0\n' > "$STUBS/scanoria-selftest"
chmod 0755 "$STUBS/systemctl" "$STUBS/curl" "$STUBS/scanoria-state" "$STUBS/nginx" "$STUBS/scanoria-selftest"

hx() {
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || R='{"code":"NO_OUTPUT"}'
	echo "--- $1 : $(jq -c '{code, message}' <<< "$R")"
	sed 's/^/     /' "$TMP/helper.err" | tail -n 30
	cat "$TMP/helper.err" >> "$TMP/helper.all"
}
code() { jq -r .code <<< "$R"; }
pq() { runuser -u postgres -- psql -X -A -t -q -v ON_ERROR_STOP=1 -d "${2:-scanoria}" -c "$1"; }

# --- 1. Base de la console, clé de la console, secrets scellés ---------------------------
systemctl start postgresql.service
PGPW="b53-live-$(rnd 9)"
pq "ALTER USER postgres PASSWORD '$PGPW'" postgres
pq "SELECT 1 FROM pg_roles WHERE rolname = 'scanoria'" postgres | grep -q 1 || pq "CREATE ROLE scanoria LOGIN" postgres
runuser -u postgres -- dropdb --if-exists scanoria
runuser -u postgres -- createdb --owner=scanoria --encoding=UTF8 --locale=en_US.UTF-8 --template=template0 scanoria
(cd "$ROOT/webui" && NUXT_DATABASE_URL="postgres://postgres:$PGPW@127.0.0.1:5432/scanoria" node migrate.mjs > /dev/null) \
	&& ok "base scanoria migrée" || { ko "migrations"; exit 1; }
CKEY="$T/var/lib/scanoria/console/secret.key"
head -c 32 /dev/urandom > "$CKEY"
chmod 0600 "$CKEY"
cp "$CKEY" "$TMP/console-key.orig"
cat > "$TMP/seal.mjs" <<-'EOF'
	import { createCipheriv, randomBytes } from 'node:crypto'
	import { readFileSync } from 'node:fs'
	const [keyFile, id, value] = process.argv.slice(2)
	const key = readFileSync(keyFile), n = randomBytes(12)
	const c = createCipheriv('aes-256-gcm', key, n); c.setAAD(Buffer.from(id))
	const enc = Buffer.concat([c.update(value, 'utf8'), c.final()])
	process.stdout.write(Buffer.concat([Buffer.from([1]), n, enc, c.getAuthTag()]).toString('base64'))
EOF
seal() { node "$TMP/seal.mjs" "$CKEY" "$1" "$2"; }
BKEY=$(python3 -c 'import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="), end="")')
SMBPW="pw-$(rnd 16)"
S3AK="scnak$(rnd 6)"
S3SK="sk-$(rnd 20)"
KID=$(uuid); CSMB=$(uuid); CS3=$(uuid)
LOCALD=$(uuid); SMBD=$(uuid); S3D=$(uuid)
cred() { # id kind username valeur
	local u=NULL
	[[ -z "$3" ]] || u="'$3'"
	pq "INSERT INTO credentials (id, kind, username, secret_enc, hint) VALUES ('$1', '$2', $u, decode('$(seal "$1" "$4")', 'base64'), '…${4: -4}')"
}
cred "$KID" backup-key "" "$BKEY"
cred "$CSMB" smb-password sauvegarde "$SMBPW"
cred "$CS3" s3-secret "$S3AK" "$S3SK"
pq "INSERT INTO appliance_settings (key, value) VALUES ('backup.key_credential_id', to_jsonb('$KID'::text))"

# --- 2. Module « service » réel (base et volume) ------------------------------------------
web() {
	jq -cn --arg img "$WEB_IMAGE" '
		{id: "web", name: "Service web de test", version: "1.0.0", type: "service", categories: ["quality"],
		 license: {spdx: "BSD-2-Clause", url: "https://exemple.test/licence", restrictions: "none"},
		 upstream: {homepage: "https://exemple.test", source: "https://exemple.test/src"},
		 image: $img, resources: {min_ram_mb: 64, min_cpu: 1, disk_mb: 50}, hostname: "web",
		 needs: {sysctl: {}, postgres: true}, requires: {modules: [], feeds: []}, conflicts: [],
		 options: {type: "object", additionalProperties: false, properties: {}},
		 health: null, upgrade: {policy: "on-demand"}, testbed_archive: null, testbed_sha256: null,
		 service: {port: 8080, health_path: "/", units: [{}],
		           volumes: [{name: "html", path: "/usr/share/nginx/html"}], backup: ["html"],
		           env: {APP_DB_URL: "{db_url_jdbc}"}, secrets: [{name: "db-password", env: "APP_DB_PASSWORD"}]}}'
}
jq -n --argjson a "$(web)" '{schema: 1, version: 1, generated_at: "2026-11-30T00:00:00Z", modules: [$a], packs: []}' > "$REL/catalog-index.json"
(cd "$REL" && sha256sum catalog-index.json > SHA256SUMS)
openssl pkeyutl -sign -inkey "$TMP/sign.key" -rawin -in "$REL/SHA256SUMS" -out "$REL/SHA256SUMS.sig"
echo '[{"tag_name": "catalog-v1", "name": "Catalogue Scanoria 1", "draft": false, "prerelease": false}]' > "$TMP/api.json"
hx refresh-catalog '{}'
hx install-modules '{"modules": [{"id": "web", "version": "1.0.0", "options": {}}], "accept_licenses": []}'
expect "module web installé (base et volume)" "$(code)" OK
VOLDIR=/var/lib/containers/storage/volumes/scanoria-mod-web_html/_data
port() { jq -r '.modules.web.host_port' "$T/var/lib/scanoria/modules/installed.json"; }
http() { curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$(port)$1"; }
MARK="MARQUEUR-B53-$(rnd 8)"
echo "$MARK" > "$VOLDIR/marqueur.html"
pq "CREATE TABLE b53 (x text); INSERT INTO b53 VALUES ('$MARK-base');" mod_web
pq "INSERT INTO appliance_settings (key, value) VALUES ('b53live.marqueur', to_jsonb('$MARK-avant'::text))"
marker() { pq "SELECT value #>> '{}' FROM appliance_settings WHERE key IN ('b53live.marqueur')"; }

# --- 3. Serveurs SMB et S3 réels ------------------------------------------------------------
podman network create --subnet 198.51.100.0/24 --gateway 198.51.100.1 "$NET" > /dev/null
mkdir -p "$TMP/smb/data" "$TMP/smb/share" "$TMP/s3/data/sauvegardes" "$TMP/s3/tls"
chown 1000:1000 "$TMP/smb/share"
cat > "$TMP/smb/data/config.yml" <<-EOF
	auth:
	  - user: sauvegarde
	    group: sauvegarde
	    uid: 1000
	    gid: 1000
	    password: $SMBPW
	global:
	  - "server min protocol = SMB3"
	share:
	  - name: sauvegardes
	    path: /samba/sauvegardes
	    browsable: yes
	    readonly: no
	    guestok: no
	    validusers: sauvegarde
	    writelist: sauvegarde
EOF
chmod 0600 "$TMP/smb/data/config.yml"
# L'image n'admet par défaut que les réseaux privés : l'appliance de test est en 198.51.100.0/24.
podman run -d --name b53-smb --network "$NET" --ip "$SMB_IP" -e SAMBA_HOSTS_ALLOW=198.51.100.0/24 -v "$TMP/smb/data:/data:Z" \
	-v "$TMP/smb/share:/samba/sauvegardes:Z" "$SMB_IMAGE" > /dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=b53 AC" \
	-keyout "$TMP/ca.key" -out "$TMP/ca.pem" 2> /dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$S3_IP" -keyout "$TMP/s3/tls/s3.key" -out "$TMP/s3.csr" 2> /dev/null
openssl x509 -req -in "$TMP/s3.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" -CAcreateserial -days 1 \
	-extfile <(printf 'subjectAltName=IP:%s\n' "$S3_IP") -out "$TMP/s3/tls/s3.crt" 2> /dev/null
chmod 0644 "$TMP/s3/tls/s3.key"
podman run -d --name b53-s3 --network "$NET" --ip "$S3_IP" -v "$TMP/s3/data:/data:Z" -v "$TMP/s3/tls:/tls:ro,Z" "$S3_IMAGE" \
	--access "$S3AK" --secret "$S3SK" --cert /tls/s3.crt --key /tls/s3.key --port ":$S3_PORT" posix /data > /dev/null
up() { python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 2)' "$1" "$2" 2> /dev/null; }
for _ in $(seq 60); do up "$SMB_IP" 445 && up "$S3_IP" "$S3_PORT" && break; sleep 1; done
up "$SMB_IP" 445 && ok "serveur SMB joignable" || { ko "serveur SMB"; podman logs --tail 40 b53-smb; }
up "$S3_IP" "$S3_PORT" && ok "serveur S3 joignable" || { ko "serveur S3"; podman logs --tail 40 b53-s3; }

pq "INSERT INTO backup_destinations (id, name, kind, config, credential_id, retention_count) VALUES
	('$LOCALD', 'locale', 'local', '{}', NULL, 7),
	('$SMBD', 'partage', 'smb', jsonb_build_object('host', '$SMB_IP', 'share', 'sauvegardes', 'path', 'scanoria'), '$CSMB', 7),
	('$S3D', 'objets', 's3', jsonb_build_object('endpoint', 'https://$S3_IP:$S3_PORT', 'bucket', 'sauvegardes',
	  'prefix', 'appliance', 'ca_pem', \$pem\$$(cat "$TMP/ca.pem")\$pem\$), '$CS3', 7)"

# === 1. Essai des destinations, épinglage, nftables ======================================
for d in "$LOCALD" "$SMBD" "$S3D"; do
	hx test-backup-destination "{\"destination_id\":\"$d\"}"
	expect "essai de la destination $(pq "SELECT name FROM backup_destinations WHERE id = '$d'")" "$(code)" OK
done
expect "dernier essai noté, sans erreur" "$(pq "SELECT count(*) FROM backup_destinations WHERE last_test_at IS NOT NULL AND last_error IS NULL")" 3
expect "adresse SMB épinglée" "$(jq -c .addresses "$T/var/lib/scanoria/backups/destinations/$SMBD.json")" "[\"$SMB_IP\"]"
RULES=$(nft list table inet scanoria_backup 2> /dev/null || true)
grep -q "ip daddr . tcp dport { $SMB_IP . 445 } accept" <<< "$RULES" && ok "nftables chargé : SMB vers le seul serveur épinglé" || ko "règle SMB absente : $RULES"
grep -q "meta skuid $BACKUP_UID ip daddr . tcp dport { $S3_IP . $S3_PORT } accept" <<< "$RULES" && ok "nftables chargé : compte de sauvegarde vers le seul S3" || ko "règle S3 absente"
as_backup() { setpriv --reuid="$BACKUP_UID" --regid="$BACKUP_UID" --clear-groups -- python3 -I -c \
	'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)' "$1" "$2" 2> /dev/null; }
as_backup "$S3_IP" "$S3_PORT" && ok "compte de sauvegarde : S3 joignable" || ko "compte de sauvegarde : S3 bloqué"
as_backup "$SMB_IP" 445 && ko "compte de sauvegarde : SMB joignable" || ok "compte de sauvegarde : tout autre serveur refusé par nftables"
[[ -z "$(find "$T/run/scanoria/backup" -mindepth 1 -maxdepth 1 -name '.cred*')" ]] && ok "identifiants SMB retirés après le montage" || ko "identifiants SMB laissés"
grep -qs " $T/run/scanoria/backup/" /proc/mounts && ko "partage resté monté après l'essai" || ok "partage démonté après l'essai"

# === 2. Sauvegarde planifiée vers les trois destinations =================================
hx run-backup '{"trigger":"schedule"}'
expect "sauvegarde planifiée" "$(code)" OK
expect "trois exécutions réussies" "$(pq "SELECT count(*) FROM backup_runs WHERE status = 'succeeded' AND trigger = 'schedule'")" 3
run_of() { pq "SELECT id FROM backup_runs WHERE destination_id = '$1' AND status = 'succeeded' ORDER BY finished_at DESC LIMIT 1"; }
arch_of() { pq "SELECT contents->>'archive' FROM backup_runs WHERE id = '$1'"; }
sha_of() { pq "SELECT sha256 FROM backup_runs WHERE id = '$1'"; }
RL=$(run_of "$LOCALD"); RSMB=$(run_of "$SMBD"); RS3=$(run_of "$S3D")
LF="$T/var/lib/scanoria/backups/local/$LOCALD/$(arch_of "$RL")"
SF="$TMP/smb/share/scanoria/$(arch_of "$RSMB")"
OF="$TMP/s3/data/sauvegardes/appliance/$(arch_of "$RS3")"
for f in "$LF" "$SF" "$OF"; do [[ -f "$f" && -f "$f.json" ]] && ok "archive et compagnon : ${f#"$TMP"/}" || ko "archive absente : ${f#"$TMP"/}"; done
expect "même archive chiffrée sur les trois destinations" "$(sha256sum "$LF" "$SF" "$OF" | cut -d' ' -f1 | sort -u | wc -l)/$(sha256sum "$LF" | cut -d' ' -f1)" "1/$(sha_of "$RL")"
expect "inventaire : module web, base et volume" "$(pq "SELECT contents->'modules'->0->>'id', contents->'modules'->0->>'database', contents->'modules'->0->'volumes'->>0 FROM backup_runs WHERE id = '$RL'")" "web|true|html"
pq "SELECT contents FROM backup_runs WHERE id = '$RL'" | grep -qiE 'secret_b64|password|BEGIN' && ko "secret dans l'inventaire" || ok "inventaire sans secret"
DIRS=("$T/var/lib/scanoria/backups/local" "$TMP/smb/share" "$TMP/s3/data/sauvegardes")
for v in "$MARK" "$BKEY" "$SMBPW" "$S3SK" "BEGIN PRIVATE KEY" "BEGIN EC PRIVATE KEY"; do
	grep -rqaF -- "$v" "${DIRS[@]}" && ko "valeur en clair dans une destination (${v:0:12}…)" || ok "aucune valeur en clair dans les destinations (${v:0:12}…)"
done
python3 - "$CKEY" "$LF" "$SF" "$OF" <<-'EOF' && ok "clé de la console absente en clair des archives" || ko "clé de la console en clair"
	import sys
	k = open(sys.argv[1], "rb").read()
	sys.exit(1 if any(k in open(p, "rb").read() for p in sys.argv[2:]) else 0)
EOF
expect "préparation vide après la sauvegarde" "$(find "$T/var/lib/scanoria/backups/stage" -mindepth 1 | wc -l)" 0
grep -qs " $T/run/scanoria/backup/" /proc/mounts && ko "partage resté monté" || ok "partage démonté après l'envoi"
pq "SELECT encode(secret_enc, 'base64') FROM credentials WHERE id = '$KID'" | tr -d '\n' > "$TMP/key.b64"
mkdir "$TMP/clair"
node "$CRYPT" decrypt "$CKEY" "$KID" "$TMP/key.b64" < "$OF" | zstd -q -d -c | tar -x -C "$TMP/clair" \
	&& ok "objet S3 déchiffré indépendamment (crypt.mjs, zstd, tar)" || ko "déchiffrement indépendant"
expect "manifeste : empreintes justes" "$(cd "$TMP/clair" && jq -r '.files[] | "\(.sha256)  \(.name)"' manifest.json | sha256sum -c --quiet - && echo oui)" oui
cmp -s "$TMP/clair/keys/secret.key" "$CKEY" && ok "clé de la console dans l'archive" || ko "clé de la console absente"
tar -tf "$TMP/clair/etc.tar" | grep -q '^pki/' && ok "AC interne et certificats dans etc.tar" || ko "pki absente d'etc.tar"
pg_restore -f "$TMP/console.sql" "$TMP/clair/console.dump" && grep -qF "$MARK-avant" "$TMP/console.sql" && ok "base de la console dans l'archive" || ko "base absente"

# === 3. Vérification ; altération et troncature détectées ===============================
pq "UPDATE appliance_settings SET value = to_jsonb('$MARK-apres'::text) WHERE key IN ('b53live.marqueur')"
echo "modifié" > "$VOLDIR/marqueur.html"
pq "UPDATE b53 SET x = 'modifié'" mod_web
for r in "$RS3" "$RSMB"; do
	hx restore-backup "{\"run_id\":\"$r\",\"mode\":\"verify\"}"
	expect "vérification (restauration d'essai) $(pq "SELECT d.kind FROM backup_runs r JOIN backup_destinations d ON d.id = r.destination_id WHERE r.id = '$r'")" "$(code)" OK
done
expect "restore_tested_at rempli" "$(pq "SELECT count(*) FROM backup_runs WHERE restore_tested_at IS NOT NULL")" 2
expect "base jetable supprimée" "$(pq "SELECT count(*) FROM pg_database WHERE datname = 'scanoria_restore_check'" postgres)" 0
expect "vérification sans toucher la base de la console" "$(marker)" "$MARK-apres"
cp "$LF" "$TMP/local.orig"; cp "$SF" "$TMP/smb.orig"
python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[len(b)//2]^=1; open(p,"wb").write(b)' "$LF"
hx restore-backup "{\"run_id\":\"$RL\",\"mode\":\"verify\"}"
expect "archive locale altérée détectée" "$(code)" E_BACKUP_INVALID
truncate -s -4096 "$SF"
hx restore-backup "{\"run_id\":\"$RSMB\",\"mode\":\"verify\"}"
expect "archive SMB tronquée détectée" "$(code)" E_BACKUP_INVALID
cp "$TMP/local.orig" "$LF"; cp "$TMP/smb.orig" "$SF"
expect "fichiers d'essai jamais laissés sur le partage" "$(find "$TMP/smb/share" -name '.scanoria-probe*' -o -name '*.part' | wc -l)" 0

# === 4. Restauration avec santé en échec : retour arrière ================================
touch "$TMP/unhealthy"
export SCANORIA_TEST_HEALTH_TIMEOUT=4
hx restore-backup "{\"run_id\":\"$RL\",\"mode\":\"restore\",\"confirm\":true}"
export SCANORIA_TEST_HEALTH_TIMEOUT=120
rm "$TMP/unhealthy"
expect "santé en échec : retour arrière" "$(code)" E_BACKUP_ROLLED_BACK
expect "retour arrière : base de la console d'avant" "$(marker)" "$MARK-apres"
expect "retour arrière : historique d'avant" "$(pq "SELECT count(*) FROM backup_runs WHERE status = 'succeeded'")" 3
cmp -s "$CKEY" "$TMP/console-key.orig" && ok "retour arrière : clé de la console intacte" || ko "clé de la console changée"
expect "retour arrière : module jamais touché" "$(cat "$VOLDIR/marqueur.html")" modifié

# === 5. Restauration complète, depuis l'archive seule ====================================
rm -rf "$T/var/lib/scanoria/backups/modules/web"
hx restore-backup "{\"run_id\":\"$RL\",\"mode\":\"restore\",\"confirm\":true}"
expect "restauration confirmée" "$(code)" OK
expect "module restauré depuis l'archive" "$(jq -r '.output.modules_restored[0] | "\(.id)/\(.status)"' <<< "$R")" web/restored
expect "base de la console restaurée" "$(marker)" "$MARK-avant"
expect "base de la console : propriétaire et locale" "$(pq "SELECT pg_get_userbyid(datdba), datcollate FROM pg_database WHERE datname = 'scanoria'" postgres)" "scanoria|en_US.UTF-8"
cmp -s "$CKEY" "$TMP/console-key.orig" && ok "clé de la console restaurée" || ko "clé de la console"
expect "volume du module restauré" "$(cat "$VOLDIR/marqueur.html")" "$MARK"
expect "base du module restaurée" "$(pq "SELECT x FROM b53" mod_web)" "$MARK-base"
expect "module servi après restauration" "$(http /marqueur.html)" 200
expect "historique réconcilié : sauvegarde restaurée réussie et vérifiée" \
	"$(pq "SELECT status, restore_tested_at IS NOT NULL FROM backup_runs WHERE id = '$RL'")" "succeeded|t"
expect "aucune exécution en cours héritée de la copie" "$(pq "SELECT count(*) FROM backup_runs WHERE status IN ('pending', 'running')")" 0
expect "copie de sécurité retirée après succès" "$(find "$T/var/lib/scanoria/backups/pre-restore" -mindepth 1 2> /dev/null | wc -l)" 0
hx test-backup-destination "{\"destination_id\":\"$SMBD\"}"
expect "essai SMB après restauration : archive retrouvée" "$(code)/$(pq "SELECT count(*) FROM backup_runs WHERE destination_id = '$SMBD' AND status = 'succeeded' AND (contents->>'imported')::boolean")" OK/1

# === 6. Rétention par nombre sur le partage, jamais la dernière ==========================
pq "UPDATE backup_destinations SET retention_count = 1 WHERE id = '$SMBD'"
hx run-backup '{"trigger":"schedule"}'
expect "deuxième sauvegarde planifiée" "$(code)" OK
expect "rétention SMB : une archive gardée" "$(find "$TMP/smb/share/scanoria" -name '*.scnbk' | wc -l)" 1
expect "rétention SMB : la dernière" "$(find "$TMP/smb/share/scanoria" -name '*.scnbk' -printf '%f\n')" "$(arch_of "$(run_of "$SMBD")")"
expect "rétention locale (7) : deux archives" "$(find "$T/var/lib/scanoria/backups/local/$LOCALD" -name '*.scnbk' | wc -l)" 2
expect "rétention des modules alignée sur les destinations" "$(jq -c . "$T/var/lib/scanoria/backups/retention.json")" '{"module_keep":7}'

# === 7. Destination supprimée : épinglage et règle retirés ==============================
pq "DELETE FROM backup_destinations WHERE id = '$S3D'"
hx test-backup-destination "{\"destination_id\":\"$S3D\"}"
expect "destination S3 supprimée" "$(code)" E_BACKUP_NOT_FOUND
[[ ! -e "$T/var/lib/scanoria/backups/destinations/$S3D.json" ]] && ok "épinglage S3 retiré" || ko "épinglage S3 gardé"
nft list table inet scanoria_backup | grep -q "$S3_IP" && ko "règle S3 gardée" || ok "règle S3 retirée de nftables"

# Aucun secret dans les journaux du helper ni dans les demandes et résultats.
for v in "$BKEY" "$SMBPW" "$S3SK"; do
	grep -rqF -- "$v" "$TMP/helper.all" "$T/var/lib/scanoria/requests" "$T"/var/lib/scanoria/*.json "$T"/run/scanoria 2> /dev/null \
		&& ko "secret journalisé (${v:0:3}…)" || ok "secret absent des journaux et résultats (${v:0:3}…)"
done

echo
echo "b53-live : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
