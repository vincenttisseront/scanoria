#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b44-live — runner Forgejo Actions (0.9, chantier D, § 8) contre un VRAI
# Forgejo et le VRAI helper root, sans mode test (job CI ci-runners-live,
# machine de test root jetable : utilisateurs, systemd, nftables réels) :
#   0. relevé amont : dernière version publiée du runner Forgejo, empreinte de
#      son index OCI et de l'image des jobs, comparées au manifeste ;
#   1. réseau Podman 198.51.100.0/24 (RFC 5737), AC jetable, Forgejo en HTTPS
#      sur 198.51.100.10 (jamais une adresse de bouclage ni de l'appliance) ;
#   2. dépôt privé avec un workflow qui joint la forge (permis) puis une autre
#      adresse (refusée par nftables) ;
#   3. ligne runner_registrations en vraie base, jeton chiffré comme par la
#      console, puis « scanoria-helper exec register-runner » : utilisateur
#      dédié, Podman sans privilège, règle meta skuid, runner enregistré ;
#   4. le job s'exécute sur le runner, la sortie hors de la forge échoue ;
#   5. « unregister-runner » : unité, utilisateur, données et règle retirés.
# Dépendances : bash, podman, skopeo, nft, systemd, openssl, curl, jq, git,
# python3, python3-yaml, node, postgresql-16 et webui/node_modules.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

[[ "$(id -u)" -eq 0 ]] || { echo "b44-live : root requis" >&2; exit 2; }
for t in podman skopeo nft openssl curl jq git node python3 systemctl runuser; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
MANIFEST="$ROOT/modules/forgejo-runner/module.yaml"
# Forgejo 17.0.2 (licence GPL-3.0-or-later), même empreinte que b34-live et b40-live.
FORGEJO_IMAGE=${SCANORIA_FORGEJO_IMAGE:-"codeberg.org/forgejo/forgejo@sha256:879f4f10a98e3e167b32cde5f7ae3af0163d50bfacf567559a27a0e95a95670c"}
NET=scanoria-b44
FORGE_IP=198.51.100.10
GATEWAY=198.51.100.1
PORT=3000
# Adresse hors forge que le job ne doit pas joindre (l'hôte, vu du réseau de la forge).
OTHER_PORT=18443
NAME=scanoria-b44-forgejo
TMP=$(mktemp -d)
CA_FILE=/usr/local/share/ca-certificates/scanoria-b44.crt
LISTENER_PID=""

cleanup() {
	[[ -n "$LISTENER_PID" ]] && kill "$LISTENER_PID" 2> /dev/null || true
	podman rm -f "$NAME" > /dev/null 2>&1 || true
	podman network rm -f "$NET" > /dev/null 2>&1 || true
	rm -f "$CA_FILE" && update-ca-certificates --fresh > /dev/null 2>&1 || true
	rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
yq() { python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$1"; }
MJSON=$(yq "$MANIFEST")
RUNNER_IMAGE=$(jq -r .image <<< "$MJSON")
JOB_IMAGE=$(jq -r .runner.job_image <<< "$MJSON")

# --- 0. Relevé amont (versions et empreintes, jamais de mémoire) ---------------------------
latest=$(skopeo list-tags docker://data.forgejo.org/forgejo/runner 2> /dev/null \
	| jq -r '.Tags[]' | grep -E '^v?[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1 || true)
if [[ -n "$latest" ]]; then
	up=$(skopeo inspect --raw "docker://data.forgejo.org/forgejo/runner:$latest" | sha256sum | cut -d' ' -f1)
	echo "relevé : runner Forgejo $latest, index sha256:$up"
	curl -fsS -m 30 "https://code.forgejo.org/forgejo/runner/raw/tag/v${latest#v}/LICENSE" 2> /dev/null | head -n 3 | sed 's/^/relevé : LICENSE : /' || true
	if [[ "$RUNNER_IMAGE" == *"@sha256:$up" ]]; then ok "manifeste : runner Forgejo à jour ($latest)"
	else echo "info : manifeste $(jq -r .version <<< "$MJSON") ($RUNNER_IMAGE), amont $latest"; fi
else
	echo "info : liste des versions du runner Forgejo indisponible"
fi
job_up=$(skopeo inspect --raw "docker://docker.io/library/node:$(jq -r .runner.job_image_version <<< "$MJSON")" 2> /dev/null | sha256sum | cut -d' ' -f1 || true)
echo "relevé : image des jobs node:$(jq -r .runner.job_image_version <<< "$MJSON"), index sha256:$job_up"
[[ "$JOB_IMAGE" == *"@sha256:$job_up" ]] && ok "manifeste : image des jobs à jour" || echo "info : image des jobs du manifeste $JOB_IMAGE"
if [[ "$RUNNER_IMAGE" == *__DIGEST__* ]]; then
	ko "manifeste forgejo-runner : empreinte à relever (voir ci-dessus)"
	exit 1
fi

# --- 1. Réseau, AC, Forgejo -----------------------------------------------------------------
podman network create --subnet 198.51.100.0/24 --gateway "$GATEWAY" "$NET" > /dev/null
cd "$TMP"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Scanoria b44 AC de test" -keyout ca.key -out ca.pem > /dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=$FORGE_IP" -keyout forge.key -out forge.csr > /dev/null 2>&1
printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$FORGE_IP" > forge.ext
openssl x509 -req -in forge.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile forge.ext -out forge.pem > /dev/null 2>&1
mkdir -p certs && cp forge.pem forge.key certs/ && chmod 755 certs && chmod 644 certs/*
# Le runner et ses jobs font confiance au magasin du système (monté en lecture seule).
cp ca.pem "$CA_FILE" && update-ca-certificates > /dev/null 2>&1
ok "réseau 198.51.100.0/24, AC jetable ajoutée au magasin du système"

env_args=()
for prefix in FORGEJO GITEA; do
	env_args+=(
		-e "${prefix}__security__INSTALL_LOCK=true"
		-e "${prefix}__server__PROTOCOL=https"
		-e "${prefix}__server__HTTP_PORT=$PORT"
		-e "${prefix}__server__DOMAIN=$FORGE_IP"
		-e "${prefix}__server__ROOT_URL=https://$FORGE_IP:$PORT/"
		-e "${prefix}__server__CERT_FILE=/certs/forge.pem"
		-e "${prefix}__server__KEY_FILE=/certs/forge.key"
		-e "${prefix}__server__DISABLE_SSH=true"
		-e "${prefix}__database__DB_TYPE=sqlite3"
		-e "${prefix}__actions__ENABLED=true"
		-e "${prefix}__service__DISABLE_REGISTRATION=true"
		-e "${prefix}__repository__DEFAULT_BRANCH=main"
		-e "${prefix}__log__LEVEL=Warn"
	)
done
podman run -d --name "$NAME" --network "$NET" --ip "$FORGE_IP" -v "$TMP/certs:/certs:ro" "${env_args[@]}" "$FORGEJO_IMAGE" > /dev/null
API="https://$FORGE_IP:$PORT/api/v1"
for _ in $(seq 1 90); do
	curl -sf -m 5 --noproxy "*" "$API/version" > /dev/null 2>&1 && break
	sleep 1
done
if curl -sf -m 5 --noproxy "*" "$API/version" > version.json; then
	ok "Forgejo $(jq -r .version version.json) en HTTPS sur $FORGE_IP"
else
	ko "Forgejo injoignable"
	podman logs "$NAME" 2>&1 | tail -n 40
	exit 1
fi
fj() { podman exec -u git "$NAME" forgejo "$@"; }
fj admin user create --admin --username scanoria-admin --password "$(openssl rand -hex 16)" --email admin@exemple.test --must-change-password=false > /dev/null
ADMIN_TOKEN=$(fj admin user generate-access-token --username scanoria-admin --token-name b44 --scopes all --raw | tail -n 1)
auth=(-H "Authorization: token $ADMIN_TOKEN")
api() { curl -sS -m 30 --noproxy "*" "${auth[@]}" -H 'content-type: application/json' "$@"; }

# --- 2. Dépôt privé et workflow -------------------------------------------------------------
api -X POST "$API/user/repos" -d '{"name": "app", "private": true, "default_branch": "main"}' > repo.json
[[ "$(jq -r .private repo.json)" == true ]] && ok "dépôt privé créé" || ko "création du dépôt ($(head -c 300 repo.json))"
git init -q -b main work
mkdir -p work/.forgejo/workflows
cat > work/.forgejo/workflows/scanoria.yml <<EOF
on: [push]
jobs:
  isolation:
    runs-on: scanoria
    steps:
      - run: echo "scanoria-job-ok \$(id -u)"
      - name: la forge est joignable
        run: timeout 10 bash -c 'exec 3<>/dev/tcp/$FORGE_IP/$PORT'
      - name: toute autre adresse est refusée
        run: |
          if timeout 10 bash -c 'exec 3<>/dev/tcp/$GATEWAY/$OTHER_PORT'; then echo "SORTIE-PERMISE"; exit 1; fi
          echo "SORTIE-REFUSEE"
EOF
git -C work add -A
git -C work -c user.name=Scanoria -c user.email=b44@exemple.test commit -qm "workflow Scanoria"

# Écoute de contrôle sur l'hôte : joignable par root, jamais par le runner.
python3 -c 'import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(16)
while True:
    c, _ = s.accept(); c.close()' "$GATEWAY" "$OTHER_PORT" &
LISTENER_PID=$!
sleep 1
timeout 5 bash -c "exec 3<>/dev/tcp/$GATEWAY/$OTHER_PORT" && ok "témoin : l'adresse hors forge répond à root" || ko "témoin hors forge injoignable"

# Jeton d'enregistrement : API du dépôt (utilisée par la console), sinon outil d'administration.
reg_token=$(api "$API/repos/scanoria-admin/app/actions/runners/registration-token" | jq -r '.token // empty' || true)
if [[ -n "$reg_token" ]]; then ok "API Forgejo : jeton d'enregistrement du dépôt"
else
	echo "info : API registration-token absente, jeton par forgejo-cli"
	reg_token=$(fj forgejo-cli actions generate-runner-token --scope scanoria-admin/app | tail -n 1)
fi
[[ "$reg_token" =~ ^[A-Za-z0-9_.-]{20,255}$ ]] || { ko "jeton d'enregistrement inattendu"; exit 1; }

# --- 3. Appliance réelle : base, clé, module installé, helper --------------------------------
# L'image des runners GitHub pose des XDG_* et HOME de l'utilisateur runner dans
# /etc/environment, repris par pam_env dans toute session utilisateur. L'appliance
# garde celui d'Ubuntu (PATH seul) : on le rétablit pour la machine de test.
if grep -qE '^(XDG_[A-Z_]+|HOME)=' /etc/environment 2> /dev/null; then
	echo "info : /etc/environment de l'hôte de CI nettoyé : $(grep -oE '^(XDG_[A-Z_]+|HOME)=' /etc/environment | tr '\n' ' ')"
	sed -i -E '/^(XDG_[A-Z_]+|HOME)=/d' /etc/environment
fi
id scanoria > /dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin scanoria
mkdir -p /etc/scanoria /var/lib/scanoria/console /var/lib/scanoria/modules /run/scanoria /opt/scanoria/node/bin
mkdir -p /var/lib/scanoria/requests/{tmp,incoming,work,done,failed}
ln -sf "$(command -v node)" /opt/scanoria/node/bin/node
[[ -f /etc/scanoria/appliance.json ]] || echo '{"fqdn": "analyse.exemple.test"}' > /etc/scanoria/appliance.json
KEY=/var/lib/scanoria/console/secret.key
[[ -s "$KEY" ]] || { head -c 32 /dev/urandom > "$KEY"; chmod 0600 "$KEY"; }
systemctl start postgresql.service
runuser -u postgres -- psql -X -q -c "ALTER USER postgres PASSWORD 'b44-live-postgres'" > /dev/null
runuser -u postgres -- psql -X -q -tAc "SELECT 1 FROM pg_database WHERE datname = 'scanoria'" | grep -q 1 \
	|| runuser -u postgres -- createdb scanoria
(cd "$ROOT/webui" && NUXT_DATABASE_URL="postgres://postgres:b44-live-postgres@127.0.0.1:5432/scanoria" node migrate.mjs > /dev/null)
ok "base scanoria migrée"
podman pull --quiet "$RUNNER_IMAGE" > /dev/null && ok "image du runner tirée par empreinte" || { ko "image du runner"; exit 1; }
jq -n --argjson m "$MJSON" '{version: 1, operations: [], modules: {"forgejo-runner": {manifest: $m, enabled: true, status: "healthy",
	installed_at: "2026-11-29T08:00:00Z", options: {}, testbed: null}}}' > /var/lib/scanoria/modules/installed.json
chmod 0600 /var/lib/scanoria/modules/installed.json

CRED=$(python3 -c 'import uuid; print(uuid.uuid4())')
REG=$(python3 -c 'import uuid; print(uuid.uuid4())')
# La valeur passe par l'entrée standard de node : retirer le saut de ligne ajouté par <<<.
sealed=$(node -e '
const { createCipheriv, randomBytes } = require("node:crypto")
const fs = require("node:fs")
const [aad, keyFile] = process.argv.slice(1)
const key = fs.readFileSync(keyFile), nonce = randomBytes(12)
const c = createCipheriv("aes-256-gcm", key, nonce); c.setAAD(Buffer.from(aad))
const enc = Buffer.concat([c.update(fs.readFileSync(0, "utf8").trimEnd(), "utf8"), c.final()])
process.stdout.write(Buffer.concat([Buffer.from([1]), nonce, enc, c.getAuthTag()]).toString("hex"))' "$CRED" "$KEY" <<< "$reg_token")
FORGE_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d scanoria \
	-v cred="$CRED" -v reg="$REG" -v forge="$FORGE_ID" -v sealed="$sealed" -v url="https://$FORGE_IP:$PORT" > /dev/null <<'SQL'
INSERT INTO credentials (id, kind, secret_enc, hint) VALUES (:'cred', 'runner-token', decode(:'sealed', 'hex'), '…b44');
INSERT INTO forges (id, kind, name, base_url) VALUES (:'forge', 'forgejo', 'b44', :'url');
INSERT INTO runner_registrations (id, module_id, forge_id, scope, labels, credential_id, status)
VALUES (:'reg', 'forgejo-runner', :'forge', 'scanoria-admin/app', '{scanoria}', :'cred', 'pending');
SQL
ok "enregistrement en base, jeton chiffré comme par la console"

helper() { "$HELPER" exec --origin cli --type "$1" --params "{\"module_id\": \"forgejo-runner\", \"registration_id\": \"$REG\"}"; }
if helper register-runner > register.json 2> register.err; then
	ok "register-runner : runner enregistré et démarré"
else
	ko "register-runner : $(jq -r '"\(.code): \(.message)"' register.json 2> /dev/null)"
	tail -n 40 register.err
	ruid=$(grep -oE 'users/[0-9]+/' register.err | head -n 1 | tr -dc 0-9)
	[[ -n "$ruid" ]] && journalctl "_UID=$ruid" --no-pager 2> /dev/null | tail -n 60
fi
grep -qF "$reg_token" register.json register.err /var/lib/scanoria/requests/done/* /run/scanoria/runners.json 2> /dev/null \
	&& ko "jeton visible dans un résultat ou un journal" || ok "jeton absent des résultats, journaux et de l'état publié"
USER_NAME=$(jq -r '.output.user // empty' register.json)
RUID=$(id -u "$USER_NAME" 2> /dev/null || echo "")
[[ -n "$RUID" ]] && ok "utilisateur dédié $USER_NAME (uid $RUID)" || ko "utilisateur dédié absent"
id -nG "$USER_NAME" 2> /dev/null | tr ' ' '\n' | grep -qx scanoria && ko "utilisateur du runner dans le groupe scanoria" || ok "utilisateur du runner hors du groupe scanoria"
nft list table inet scanoria_runners > nft.txt 2>&1 || true
grep -q "meta skuid $RUID ip daddr $FORGE_IP tcp dport $PORT accept" nft.txt && ok "nftables : sortie vers la forge seulement" || { ko "règle nftables attendue"; cat nft.txt; }
grep -qE "meta skuid $RUID counter( packets [0-9]+ bytes [0-9]+)? reject" nft.txt && ok "nftables : tout le reste refusé" || ko "refus nftables attendu"
[[ "$(stat -c '%a %G' /var/lib/scanoria/runners 2> /dev/null)" == "710 scanoria-runners" ]] && ok "racine des runners traversable par eux seuls" || ko "droits de la racine des runners : $(stat -c '%a %G' /var/lib/scanoria/runners 2> /dev/null)"
[[ "$(stat -c %a "/var/lib/scanoria/runners/$REG/etc" 2> /dev/null)" == 750 ]] && ok "configuration du runner en lecture seule pour lui" || ko "droits de la configuration"
[[ ! -e "/var/lib/scanoria/runners/$REG/etc/registration-token" ]] && ok "jeton d'enregistrement supprimé après usage" || ko "jeton d'enregistrement resté sur disque"
pgrep -a -u "$RUID" 2> /dev/null | grep -qF -- "$reg_token" && ko "jeton dans un argv" || ok "jeton jamais dans un argv"
api "$API/repos/scanoria-admin/app/actions/runners" > runners.json || true
echo "info : API des runners du dépôt : $(head -c 200 runners.json)"

# --- 4. Job exécuté, sortie hors forge refusée ----------------------------------------------
git -C work -c http.extraHeader="Authorization: token $ADMIN_TOKEN" push -q "https://$FORGE_IP:$PORT/scanoria-admin/app.git" main 2> push.err || { ko "push"; cat push.err; }
status=""
for _ in $(seq 1 120); do
	api "$API/repos/scanoria-admin/app/actions/tasks?limit=10" > tasks.json || true
	status=$(jq -r '(.workflow_runs // [])[0].status // empty' tasks.json)
	[[ "$status" == success || "$status" == failure || "$status" == cancelled ]] && break
	sleep 5
done
echo "info : tâches Actions : $(jq -c '[(.workflow_runs // [])[] | {name, status}]' tasks.json 2> /dev/null)"
[[ "$status" == success ]] && ok "job exécuté sur le runner Scanoria, sortie hors forge refusée" || ko "job : état « ${status:-aucun} »"
journalctl --user -M "$USER_NAME@" -u scanoria-ci-runner.service --no-pager 2> /dev/null | tail -n 60 > runner.log || true
grep -q "SORTIE-PERMISE" runner.log && ko "le job a joint une adresse hors forge" || true
podman --remote=false ps -a --format '{{.Names}}' 2> /dev/null | grep -q "^scanoria-ci-" && ko "conteneur du runner visible côté root" || ok "conteneurs du runner hors du magasin de root"
(cd / && runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR="/run/user/$RUID" HOME="/var/lib/scanoria/runners/$REG/home" podman ps -a --format '{{.Names}} {{.Image}}') > user-ps.txt 2>&1 || true
echo "info : conteneurs de l'utilisateur : $(tr '\n' ';' < user-ps.txt)"
grep -v "scanoria-ci-" user-ps.txt | grep -q "scanoria-job" && ko "conteneur de job non nettoyé" || ok "conteneurs de job nettoyés après le job"
if [[ "$status" != success ]]; then
	tail -n 60 runner.log
fi

# --- 5. Retrait -----------------------------------------------------------------------------
if helper unregister-runner > unregister.json 2> unregister.err; then ok "unregister-runner : retrait terminé"
else ko "unregister-runner : $(jq -r '"\(.code): \(.message)"' unregister.json 2> /dev/null)"; tail -n 20 unregister.err; fi
id "$USER_NAME" > /dev/null 2>&1 && ko "utilisateur du runner resté" || ok "utilisateur du runner supprimé"
[[ ! -e "/var/lib/scanoria/runners/$REG" ]] && ok "données du runner supprimées" || ko "données du runner restées"
[[ ! -e "/etc/containers/systemd/users/$RUID" ]] && ok "unité Quadlet supprimée" || ko "unité Quadlet restée"
nft list table inet scanoria_runners 2> /dev/null | grep -q "skuid $RUID" && ko "règle nftables restée" || ok "règle nftables retirée"
helper unregister-runner > again.json 2>&1 && [[ "$(jq -r .output.removed again.json)" == false ]] && ok "retrait idempotent" || ko "second retrait"

echo
echo "b44-live : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
