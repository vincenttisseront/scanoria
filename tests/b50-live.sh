#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b50-live — recette éphémère et DAST avant production (0.10, J14) contre un
# VRAI Forgejo (API et Actions) et un vrai PostgreSQL (job CI recette-live,
# machine de test root jetable) :
#   1. AC jetable, certificat de forge.exemple.test ;
#   2. Forgejo en conteneur (image épinglée par empreinte, même que b40-live),
#      HTTPS et Actions actifs ; administrateur et compte de service
#      (scanoria-bot, droits réduits) et leurs jetons ;
#   3. la console (tests/integration/recette-live.test.ts) : workflow_dispatch
#      de la CD de recette seulement, URL rapportée hors modèle refusée, cible
#      DAST éphémère créée par le chantier A (demande resolve-dast-target),
#      DAST favorable puis workflow_dispatch de production une seule fois ;
#      DAST défavorable : production arrêtée net, aucune CD de production ;
#   4. nettoyage : conteneur, entrées /etc/hosts.
# L'épinglage des adresses par le helper et l'analyse DAST elle-même sont
# simulés ici (ils ont leurs batteries dans le chantier A).
# Moteur : podman (CI) ; SCANORIA_ENGINE=docker pour une machine de développement.
# Dépendances : bash, openssl, curl, jq, podman, postgresql-16, node et webui/node_modules.

# shellcheck disable=SC2015
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "b50-live : root requis" >&2; exit 2; }
ENGINE=${SCANORIA_ENGINE:-podman}
for t in openssl curl jq node "$ENGINE"; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# Forgejo 17.0.2 (licence GPL-3.0-or-later), même empreinte que b34-live.
FORGEJO_IMAGE=${SCANORIA_FORGEJO_IMAGE:-"codeberg.org/forgejo/forgejo@sha256:879f4f10a98e3e167b32cde5f7ae3af0163d50bfacf567559a27a0e95a95670c"}
CLI=${SCANORIA_FORGEJO_CLI:-forgejo}
NAME=scanoria-b50-forgejo
PORT=3000
TMP=$(mktemp -d)
HOSTS_MARK="# scanoria-b50"
cleanup() {
	"$ENGINE" rm -f "$NAME" > /dev/null 2>&1 || true
	sed -i "/$HOSTS_MARK\$/d" /etc/hosts || true
	rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }

# --- 1. AC et certificat jetables -----------------------------------------------------------
cd "$TMP"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Scanoria b50 AC de test" -keyout ca.key -out ca.pem > /dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=forge.exemple.test" -keyout forge.key -out forge.csr > /dev/null 2>&1
printf 'subjectAltName=DNS:forge.exemple.test\nextendedKeyUsage=serverAuth\n' > forge.ext
openssl x509 -req -in forge.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile forge.ext -out forge.pem > /dev/null 2>&1
mkdir -p certs && cp forge.pem forge.key certs/ && chmod 755 certs && chmod 644 certs/*
printf '127.0.0.1 forge.exemple.test analyse.exemple.test %s\n' "$HOSTS_MARK" >> /etc/hosts
ok "AC jetable et certificat émis"

# --- 2. Forgejo (Actions) -----------------------------------------------------------------
env_args=()
for prefix in FORGEJO GITEA; do
	env_args+=(
		-e "${prefix}__security__INSTALL_LOCK=true"
		-e "${prefix}__server__PROTOCOL=https"
		-e "${prefix}__server__HTTP_PORT=$PORT"
		-e "${prefix}__server__DOMAIN=forge.exemple.test"
		-e "${prefix}__server__ROOT_URL=https://forge.exemple.test:$PORT/"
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
"$ENGINE" run -d --name "$NAME" --network host -v "$TMP/certs:/certs:ro" "${env_args[@]}" "$FORGEJO_IMAGE" > /dev/null
for _ in $(seq 1 90); do
	curl -sf -m 5 --noproxy "*" --cacert "$TMP/ca.pem" "https://forge.exemple.test:$PORT/api/v1/version" > /dev/null 2>&1 && break
	sleep 1
done
if curl -sf -m 5 --noproxy "*" --cacert "$TMP/ca.pem" "https://forge.exemple.test:$PORT/api/v1/version" > "$TMP/version.json"; then
	ok "Forgejo démarré en HTTPS (version $(jq -r .version "$TMP/version.json"))"
else
	ko "Forgejo injoignable"
	"$ENGINE" logs "$NAME" 2>&1 | tail -n 40
	exit 1
fi

fj() { "$ENGINE" exec -u git "$NAME" "$CLI" admin user "$@"; }
pw() { openssl rand -hex 16; }
fj create --admin --username scanoria-admin --password "$(pw)" --email admin@exemple.test --must-change-password=false > /dev/null
fj create --username scanoria-bot --password "$(pw)" --email scanoria-bot@exemple.test --must-change-password=false > /dev/null
tok() { fj generate-access-token --username "$1" --token-name "b50-$1" --scopes "$2" --raw | tail -n 1; }
jq -n --arg admin "$(tok scanoria-admin all)" \
	--arg bot "$(tok scanoria-bot read:user,read:organization,write:repository)" \
	'{admin: $admin, bot: $bot}' > "$TMP/tokens.json"
chmod 600 "$TMP/tokens.json"
[[ $(jq '[.[] | select(length >= 20)] | length' "$TMP/tokens.json") -eq 2 ]] && ok "comptes et jetons créés (compte de service à droits réduits)" || ko "jetons Forgejo"

# --- 3. Console contre le vrai Forgejo -------------------------------------------------------
if [[ -z "${DATABASE_URL:-}" ]]; then
	systemctl start postgresql.service
	PGPW=$(openssl rand -hex 16)
	runuser -u postgres -- psql -X -q -c "ALTER USER postgres PASSWORD '$PGPW'" > /dev/null
	DATABASE_URL="postgres://postgres:$PGPW@127.0.0.1:5432/postgres"
fi
if (cd "$ROOT/webui" && DATABASE_URL="$DATABASE_URL" \
	SCANORIA_RECETTE_FORGEJO_URL="https://forge.exemple.test:$PORT" SCANORIA_RECETTE_CA="$TMP/ca.pem" SCANORIA_RECETTE_TOKENS="$TMP/tokens.json" \
	node_modules/.bin/vitest run --project server tests/integration/recette-live.test.ts); then
	ok "console : recette d'abord, cible éphémère conforme, production seulement sur DAST favorable"
else
	ko "console contre le vrai Forgejo"
	"$ENGINE" logs "$NAME" 2>&1 | tail -n 40
fi

echo
echo "b50-live : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
