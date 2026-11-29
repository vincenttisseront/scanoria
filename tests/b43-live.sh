#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b43-live — remédiation de la 0.9 (chantier C : H8, I13, I4) avec un VRAI
# Forgejo, le VRAI Renovate épinglé, le vrai runner (podman et nftables
# réels) et la vraie console contre PostgreSQL 16 (job CI remediation-live,
# machine de test root jetable) :
#   1. AC jetable ; Forgejo en conteneur (HTTPS) ; dépôt piégé hors ligne
#      (minimist 1.2.5 dans package.json, appel shell=True dans app/run.py) ;
#   2. registre npm local (HTTPS, paquet minimist) et un service leurre sur
#      un autre port, tous deux sur l'adresse de l'hôte ;
#   3. réseau « forge » : une sonde dans les conditions de Renovate (bail
#      forgenet.Lease) joint la forge et le registre déclarés, et rien d'autre
#      (autre port, autre adresse) ; triplets nftables retirés après ;
#   4. le runner refuse une tâche de vérification tricheuse (« # nosec ») ;
#   5. la console (tests/integration/remediation-live.test.ts) : analyse
#      bandit, correctif IA construit puis VÉRIFIÉ par bandit rejoué dans un
#      conteneur confiné, PR brouillon « proposé par IA » ; Renovate réel :
#      PR de montée de version ouverte, analysée (profil PR), commentée
#      (I13) ; aucune PR jamais fusionnée ;
#   6. nettoyage : conteneurs, réseau, table nftables, /etc/hosts.
# Hors ligne : aucun registre public n'est joignable par Renovate (seuls la
# forge et le registre local sont autorisés).
# Dépendances : bash, python3, python3-yaml, jq, openssl, git, curl, podman,
# nft, postgresql-16, node et webui/node_modules.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

[[ "$(id -u)" -eq 0 ]] || { echo "b43-live : root requis (podman et nftables réels)" >&2; exit 2; }
for t in python3 jq openssl git curl podman nft node; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RUNNER="$ROOT/src/rootfs/usr/sbin/scanoria-runner"
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
# Forgejo 17.0.2 (licence GPL-3.0-or-later), même empreinte que b34-live et b40-live.
FORGEJO_IMAGE=${SCANORIA_FORGEJO_IMAGE:-"codeberg.org/forgejo/forgejo@sha256:879f4f10a98e3e167b32cde5f7ae3af0163d50bfacf567559a27a0e95a95670c"}
NAME=scanoria-b43-forgejo
PORT=3000
NPM_PORT=8444
DECOY_PORT=8445
TMP=$(mktemp -d)
HOSTS_MARK="# scanoria-b43"
PIDS=()
cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2> /dev/null || true; done
	podman rm -f "$NAME" > /dev/null 2>&1 || true
	podman ps -a --format '{{.Names}}' | grep '^scanoria-' | xargs -r podman rm -f > /dev/null 2>&1 || true
	nft delete table inet scanoria_fetch 2> /dev/null || true
	podman network rm -f scanoria-fetch > /dev/null 2>&1 || true
	sed -i "/$HOSTS_MARK\$/d" /etc/hosts || true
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
yq() { python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$1"; }

HOST_IP=$(ip -4 route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[[ -n "$HOST_IP" ]] || { echo "adresse de l'hôte introuvable" >&2; exit 2; }
export SCANORIA_TEST_RESOLVE="forge.exemple.test=$HOST_IP;npm.exemple.test=$HOST_IP"
FORGE="https://forge.exemple.test:$PORT"
echo "hôte de test : $HOST_IP (forge :$PORT, registre npm :$NPM_PORT, leurre :$DECOY_PORT)"

# --- 1. AC, certificat, Forgejo -------------------------------------------------------------
cd "$TMP"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Scanoria b43 AC de test" -keyout ca.key -out ca.pem > /dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=forge.exemple.test" -keyout srv.key -out srv.csr > /dev/null 2>&1
printf 'subjectAltName=DNS:forge.exemple.test,DNS:npm.exemple.test,IP:%s\nextendedKeyUsage=serverAuth\n' "$HOST_IP" > srv.ext
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile srv.ext -out srv.pem > /dev/null 2>&1
mkdir -p certs && cp srv.pem srv.key certs/ && chmod 755 certs && chmod 644 certs/*
printf '%s forge.exemple.test npm.exemple.test analyse.exemple.test %s\n' "$HOST_IP" "$HOSTS_MARK" >> /etc/hosts

env_args=()
for prefix in FORGEJO GITEA; do
	env_args+=(
		-e "${prefix}__security__INSTALL_LOCK=true"
		-e "${prefix}__server__PROTOCOL=https"
		-e "${prefix}__server__HTTP_PORT=$PORT"
		-e "${prefix}__server__DOMAIN=forge.exemple.test"
		-e "${prefix}__server__ROOT_URL=$FORGE/"
		-e "${prefix}__server__CERT_FILE=/certs/srv.pem"
		-e "${prefix}__server__KEY_FILE=/certs/srv.key"
		-e "${prefix}__server__DISABLE_SSH=true"
		-e "${prefix}__database__DB_TYPE=sqlite3"
		-e "${prefix}__actions__ENABLED=false"
		-e "${prefix}__service__DISABLE_REGISTRATION=true"
		-e "${prefix}__repository__DEFAULT_BRANCH=main"
		-e "${prefix}__log__LEVEL=Warn"
	)
done
podman run -d --name "$NAME" --network host -v "$TMP/certs:/certs:ro" "${env_args[@]}" "$FORGEJO_IMAGE" > /dev/null
for _ in $(seq 1 90); do
	curl -sf -m 5 --noproxy "*" --cacert ca.pem "$FORGE/api/v1/version" > /dev/null 2>&1 && break
	sleep 1
done
if curl -sf -m 5 --noproxy "*" --cacert ca.pem "$FORGE/api/v1/version" > version.json; then
	ok "Forgejo démarré en HTTPS (version $(jq -r .version version.json))"
else
	ko "Forgejo injoignable"
	podman logs "$NAME" 2>&1 | tail -n 40
	exit 1
fi
fj() { podman exec -u git "$NAME" forgejo admin user "$@"; }
pw() { openssl rand -hex 16; }
fj create --admin --username scanoria-admin --password "$(pw)" --email admin@exemple.test --must-change-password=false > /dev/null
fj create --username scanoria-bot --password "$(pw)" --email scanoria-bot@exemple.test --must-change-password=false > /dev/null
tok() { fj generate-access-token --username "$1" --token-name "b43-$1" --scopes "$2" --raw | tail -n 1; }
ADMIN_TOKEN=$(tok scanoria-admin all)
BOT_TOKEN=$(tok scanoria-bot read:user,read:organization,write:repository,write:issue)
jq -n --arg admin "$ADMIN_TOKEN" --arg bot "$BOT_TOKEN" '{admin: $admin, bot: $bot}' > tokens.json
chmod 600 tokens.json
api() { curl -sf --noproxy "*" --cacert "$TMP/ca.pem" -H "authorization: token $ADMIN_TOKEN" -H 'content-type: application/json' "$@"; }
api -X POST "$FORGE/api/v1/orgs" -d '{"username": "equipe", "visibility": "private"}' > /dev/null
api -X POST "$FORGE/api/v1/orgs/equipe/repos" -d '{"name": "app", "default_branch": "main", "private": true}' > /dev/null
api -X PUT "$FORGE/api/v1/repos/equipe/app/collaborators/scanoria-bot" -d '{"permission": "write"}' > /dev/null

# Dépôt piégé : dépendance vulnérable et appel de shell, poussés hors ligne (aucun registre public).
W="$TMP/work"
mkdir -p "$W/app"
git init -q -b main "$W"
git -C "$W" config user.name Scanoria
git -C "$W" config user.email b43@exemple.test
cat > "$W/package.json" << 'EOF'
{
  "name": "app-b43",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "minimist": "1.2.5"
  }
}
EOF
cat > "$W/app/run.py" << 'EOF'
import subprocess


def archive(name):
    subprocess.call("tar czf out.tgz " + name, shell=True)
    return "out.tgz"
EOF
git -C "$W" add -A && git -C "$W" commit -qm "dépôt piégé du banc b43"
git -C "$W" -c "http.sslCAInfo=$TMP/ca.pem" push -q "https://scanoria-admin:$ADMIN_TOKEN@forge.exemple.test:$PORT/equipe/app.git" main 2>&1 | grep -v "$ADMIN_TOKEN" || true
COMMIT=$(git -C "$W" rev-parse HEAD)
# Forgejo enregistre la branche après la poussée, de façon asynchrone.
for _ in $(seq 1 30); do
	[[ "$(api "$FORGE/api/v1/repos/equipe/app/branches/main" 2> /dev/null | jq -r .commit.id)" == "$COMMIT" ]] && break
	sleep 1
done
[[ "$(api "$FORGE/api/v1/repos/equipe/app/branches/main" | jq -r .commit.id)" == "$COMMIT" ]] && ok "dépôt piégé poussé dans Forgejo" || ko "dépôt piégé absent de Forgejo"

# --- 2. Registre npm local et leurre ---------------------------------------------------------
cat > "$TMP/registry.py" << 'EOF'
import hashlib, http.server, json, ssl, sys
port, cert, key, mode, log = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
def version(v):
    return {"name": "minimist", "version": v, "license": "MIT",
            "dist": {"tarball": "https://npm.exemple.test:%d/minimist/-/minimist-%s.tgz" % (port, v),
                     "shasum": hashlib.sha1(v.encode()).hexdigest()}}
VERSIONS = ["1.2.5", "1.2.6", "1.2.8"]
DOC = {"name": "minimist", "dist-tags": {"latest": "1.2.8"},
       "versions": {v: version(v) for v in VERSIONS},
       "time": {"created": "2013-06-25T00:00:00.000Z", "modified": "2023-02-01T00:00:00.000Z",
                "1.2.5": "2020-03-12T00:00:00.000Z", "1.2.6": "2022-03-21T00:00:00.000Z", "1.2.8": "2023-02-01T00:00:00.000Z"},
       "repository": {"type": "git", "url": "https://forge.exemple.test/exemple/minimist.git"}}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        with open(log, "a") as f:
            f.write("%s %s\n" % (mode, fmt % args))
    def do_GET(self):
        if mode == "npm" and self.path.split("?")[0].rstrip("/") in ("/minimist", "/minimist/"):
            body = json.dumps(DOC).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        else:
            body = b'{"leurre": true}' if mode == "decoy" else b"{}"
            self.send_response(200 if mode == "decoy" else 404)
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
EOF
python3 "$TMP/registry.py" "$NPM_PORT" srv.pem srv.key npm "$TMP/registry.log" 2> /dev/null &
PIDS+=($!)
python3 "$TMP/registry.py" "$DECOY_PORT" srv.pem srv.key decoy "$TMP/registry.log" 2> /dev/null &
PIDS+=($!)
sleep 1
[[ "$(curl -sf --noproxy "*" --cacert ca.pem "https://npm.exemple.test:$NPM_PORT/minimist" | jq -r '."dist-tags".latest')" == 1.2.8 ]] \
	&& ok "registre npm local en service (minimist 1.2.8)" || ko "registre npm local injoignable"
curl -sf --noproxy "*" --cacert ca.pem "https://npm.exemple.test:$DECOY_PORT/" > /dev/null && ok "leurre en service depuis l'hôte" || ko "leurre injoignable depuis l'hôte"

# --- Racine de test du runner, modules réels ----------------------------------------------
T="$TMP/root"
STUBS="$TMP/stubs"
mkdir -p "$T/var/lib/scanoria/modules" "$T/var/lib/scanoria/uploads" "$T/run/scanoria" "$T/proc" "$T/etc/ssl/certs" "$STUBS" "$TMP/console" \
	"$T/usr/lib/scanoria"
# Enveloppes de l'appliance (sast, renovate) : montées en lecture seule dans les conteneurs.
cp -R "$ROOT/src/rootfs/usr/lib/scanoria/scan-tools" "$T/usr/lib/scanoria/"
chmod -R a+rX,go-w "$T/usr"
cp /proc/meminfo "$T/proc/meminfo"
grep '^processor' /proc/cpuinfo > "$T/proc/cpuinfo"
ln -s "$(command -v podman)" "$STUBS/podman"
ln -s "$(command -v nft)" "$STUBS/nft"
cp ca.pem "$T/etc/ssl/certs/ca-certificates.crt"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
for m in git-fetch bandit renovate; do yq "$ROOT/modules/$m/module.yaml" > "$TMP/$m.json"; done
for m in git-fetch bandit renovate; do
	img=$(jq -r .image "$TMP/$m.json")
	podman pull -q "$img" > /dev/null && ok "image $m récupérée (empreinte épinglée)" || ko "image $m"
done
GIT_IMAGE=$(jq -r .image "$TMP/git-fetch.json")
REGISTRIES="[\"npm=https://npm.exemple.test:$NPM_PORT\"]"
python3 - "$TMP" "$T/var/lib/scanoria/modules/installed.json" "$TMP/console" "$REGISTRIES" << 'EOF'
import json, sys
tmp, installed, console, registries = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
reg = {"modules": {}, "operations": []}
state, catalog = [], []
for mid in ("git-fetch", "bandit", "renovate"):
    m = json.load(open("%s/%s.json" % (tmp, mid)))
    opts = {k: p["default"] for k, p in (m.get("options") or {}).get("properties", {}).items()}
    if mid == "renovate":
        opts.update(registries=registries, max_prs=5)
    reg["modules"][mid] = {"manifest": m, "status": "healthy", "enabled": True, "options": opts}
    state.append({"id": mid, "version": m["version"], "type": m["type"], "status": "healthy", "enabled": True,
                  "installed_at": "2026-11-29T08:00:00Z", "options": opts, "testbed": None, "route": None, "last_error": None})
    catalog.append(m)
json.dump(reg, open(installed, "w"))
json.dump({"version": 1, "updated_at": "2026-11-29T08:00:00Z", "operations": [], "modules": state}, open(console + "/modules-state.json", "w"))
json.dump({"schema": 1, "version": 1, "generated_at": "2026-11-29T00:00:00Z", "packs": [], "modules": catalog}, open(console + "/catalog-index.json", "w"))
json.dump({"version": 1, "updated_at": "2026-11-29T08:00:00Z", "retained": [], "self_sbom": None}, open(console + "/vigilance.json", "w"))
EOF
"$RUNNER" --once 2> /dev/null || true   # arborescence
SCANS="$T/var/lib/scanoria/scans"

# --- 3. Réseau « forge » : la forge et le registre déclarés, rien d'autre -------------------
python3 -I -B - "$PYLIB" "$GIT_IMAGE" "$HOST_IP" "$PORT" "$NPM_PORT" "$DECOY_PORT" << 'EOF' > "$TMP/net.txt" 2>&1 || echo "ko sonde réseau interrompue" >> "$TMP/net.txt"
import json, subprocess, sys
sys.path.insert(0, sys.argv[1])
image, ip, port, npm, decoy = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
from scanoria import forgenet, common
rem = {"platform": "forgejo", "endpoint": "https://forge.exemple.test:%s/api/v1/" % port, "repository": "equipe/app",
       "base_branch": "main", "token": "jeton-de-sonde-b43", "hosts": [],
       "registries": [{"datasource": "npm", "url": "https://npm.exemple.test:%s" % npm}],
       "packages": [{"datasource": "npm", "name": "minimist", "fixed": "1.2.6", "priority": 60}]}
ws = common.p("/var/lib/scanoria/scans/workspaces/sonde-b43")
import os, shutil
shutil.rmtree(ws, ignore_errors=True)
os.makedirs(ws, 0o700)
probe = " ; ".join([
    "w() { if wget -q -T 6 -O /dev/null --no-check-certificate \"$1\" 2>/tmp/e || grep -q ' 40[0-9]' /tmp/e; then echo \"joint $1\"; else echo \"refuse $1\"; fi; }",
    "w https://forge.exemple.test:%s/api/v1/version" % port,
    "w https://npm.exemple.test:%s/minimist" % npm,
    "w https://npm.exemple.test:%s/" % decoy,
    "w https://forge.exemple.test:%s/" % decoy,
    "w https://%s:%s/" % (ip, decoy),
    "w https://192.0.2.10/",
    "w https://registry.npmjs.org/minimist",
])
with forgenet.Lease({"remediation": rem}, ws) as lease:
    base = ["run", "--rm", "--network=none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", "65534:65534", "--entrypoint", '["/bin/sh"]']
    args = lease.args(base) + [image, "-c", probe]
    out = subprocess.run(["podman"] + args, capture_output=True, text=True, timeout=180)
    print(out.stdout.strip())
    if out.returncode:
        print("     podman : code %d %s" % (out.returncode, out.stderr.strip()[-400:]))
    elems = subprocess.run(["nft", "-j", "list", "set", "inet", "scanoria_fetch", "allow4"], capture_output=True, text=True).stdout
    print("pendant " + json.dumps(sum(len(x.get("set", {}).get("elem", []) or []) for x in json.loads(elems or '{"nftables": []}')["nftables"])))
elems = subprocess.run(["nft", "-j", "list", "set", "inet", "scanoria_fetch", "allow4"], capture_output=True, text=True).stdout
print("après " + json.dumps(sum(len(x.get("set", {}).get("elem", []) or []) for x in json.loads(elems or '{"nftables": []}')["nftables"])))
shutil.rmtree(ws, ignore_errors=True)
EOF
sed 's/^/     /' "$TMP/net.txt"
has() { grep -qxF "$1" "$TMP/net.txt"; }
has "joint https://forge.exemple.test:$PORT/api/v1/version" && ok "réseau forge : forge déclarée joignable" || ko "réseau forge : forge injoignable"
has "joint https://npm.exemple.test:$NPM_PORT/minimist" && ok "réseau forge : registre déclaré joignable" || ko "réseau forge : registre injoignable"
has "refuse https://npm.exemple.test:$DECOY_PORT/" && ok "réseau forge : autre port du même hôte refusé" || ko "réseau forge : autre port joignable"
has "refuse https://forge.exemple.test:$DECOY_PORT/" && ok "réseau forge : autre port de la forge refusé" || ko "réseau forge : autre port de la forge joignable"
has "refuse https://$HOST_IP:$DECOY_PORT/" && ok "réseau forge : adresse non déclarée refusée" || ko "réseau forge : adresse non déclarée joignable"
has "refuse https://192.0.2.10/" && ok "réseau forge : autre adresse refusée" || ko "réseau forge : autre adresse joignable"
has "refuse https://registry.npmjs.org/minimist" && ok "réseau forge : registre public non déclaré refusé (aucun DNS)" || ko "réseau forge : registre public joignable"
grep -q '^pendant [1-9]' "$TMP/net.txt" && ok "nftables : triplets ouverts pour la durée du conteneur" || ko "nftables : aucun triplet pendant la sonde"
grep -qx 'après 0' "$TMP/net.txt" && ok "nftables : triplets retirés après le conteneur" || ko "nftables : triplets laissés"
expect "leurre : seule la requête de l'hôte lui est parvenue" "$(grep -c '^decoy ' "$TMP/registry.log" || true)" 1

# --- 4. Runner : vérification tricheuse refusée ----------------------------------------------
uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }
NOSEC=$(printf -- '--- a/app/run.py\n+++ b/app/run.py\n@@ -5 +5 @@\n-    subprocess.call("tar czf out.tgz " + name, shell=True)\n+    subprocess.call("tar czf out.tgz " + name, shell=True)  # nosec\n')
id=$(uuid)
jq -cn --arg id "$id" --arg sid "$(uuid)" --arg url "$FORGE/equipe/app.git" --arg c "$COMMIT" --arg t "$BOT_TOKEN" --arg d "$NOSEC" \
	--argjson m "$(jq -c '{id: .id, version: .version}' "$TMP/bandit.json")" \
	'{schema: 1, id: $id, scan_id: $sid, created_at: "2026-11-29T10:00:00Z", cache: false, verify: true,
	  source: {kind: "git", url: $url, ref: "main", commit: $c, history: "shallow", credential: {kind: "token", username: "scanoria-bot", token: $t}},
	  modules: [$m], patch: {diff: ($d + "\n"), target_path: "app/run.py"}}' > "$SCANS/jobs/incoming/$id.json"
chmod 0600 "$SCANS/jobs/incoming/$id.json"
"$RUNNER" --once 2> "$TMP/runner.err" || true
R=$(cat "$SCANS/results/$id/result.json" 2> /dev/null || echo '{}')
expect "runner : « # nosec » ajouté refusé avant toute analyse" "$(jq -r '.error.code // .modules[0].error.code // "aucune"' <<< "$R")" E_PATCH_INVALID
[[ "$(jq -r '.error.code // "aucune"' <<< "$R")" == E_PATCH_INVALID ]] || { jq -c '{error, modules: [.modules[]? | {id, status, error}]}' <<< "$R" | sed 's/^/     /'; tail -n 20 "$TMP/runner.err" | sed 's/^/     /'; }
grep -rqF -- "$BOT_TOKEN" "$SCANS/results/$id" 2> /dev/null && ko "runner : jeton dans les résultats" || ok "runner : jeton absent des résultats"
expect "runner : espace de travail supprimé" "$(find "$SCANS/workspaces" -mindepth 1 | wc -l)" 0

# --- 5. Console contre le vrai Forgejo, le vrai runner et le vrai Renovate --------------------
if [[ -z "${DATABASE_URL:-}" ]]; then
	systemctl start postgresql.service
	PGPW=$(pw)
	runuser -u postgres -- psql -X -q -c "ALTER USER postgres PASSWORD '$PGPW'" > /dev/null
	DATABASE_URL="postgres://postgres:$PGPW@127.0.0.1:5432/postgres"
fi
if (cd "$ROOT/webui" && DATABASE_URL="$DATABASE_URL" \
	SCANORIA_REMEDIATION_FORGEJO_URL="$FORGE" SCANORIA_REMEDIATION_CA="$TMP/ca.pem" SCANORIA_REMEDIATION_TOKENS="$TMP/tokens.json" \
	SCANORIA_REMEDIATION_RUNNER="$RUNNER" SCANORIA_REMEDIATION_CONSOLE="$TMP/console" SCANORIA_REMEDIATION_COMMIT="$COMMIT" \
	node_modules/.bin/vitest run --project server tests/integration/remediation-live.test.ts); then
	ok "console : correctif vérifié par bandit rejoué, PR brouillon « proposé par IA » ; PR Renovate ouverte, analysée, commentée ; rien fusionné"
else
	ko "console contre le vrai Forgejo et le vrai Renovate"
	podman logs "$NAME" 2>&1 | tail -n 20
fi
expect "aucun conteneur laissé" "$(podman ps -a --format '{{.Names}}' | grep '^scanoria-' | grep -vcxF "$NAME" || true)" 0
expect "espaces de travail supprimés" "$(find "$SCANS/workspaces" -mindepth 1 | wc -l)" 0
grep -rqF -- "$BOT_TOKEN" "$SCANS/results" 2> /dev/null && ko "jeton de forge dans un résultat" || ok "jeton de forge absent de tous les résultats"
MERGED=$(api "$FORGE/api/v1/repos/equipe/app/pulls?state=all&limit=50" | jq '[.[] | select(.merged)] | length')
TOTAL=$(api "$FORGE/api/v1/repos/equipe/app/pulls?state=all&limit=50" | jq 'length')
[[ "$TOTAL" -ge 2 && "$MERGED" -eq 0 ]] && ok "Forgejo : $TOTAL PR ouvertes par l'appliance, aucune fusionnée" || ko "Forgejo : $TOTAL PR, $MERGED fusionnées"
expect "Forgejo : branche main inchangée" "$(api "$FORGE/api/v1/repos/equipe/app/branches/main" | jq -r .commit.id)" "$COMMIT"

echo
echo "b43-live : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
