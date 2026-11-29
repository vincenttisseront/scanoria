#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b42-live — tickets synchronisés (0.9, chantier B : H9, I26) contre un VRAI
# Forgejo (job CI tickets-live, machine de test root jetable) :
#   1. AC jetable, certificat de forge.exemple.test ;
#   2. Forgejo en conteneur (image épinglée par empreinte), HTTPS ;
#      administrateur et compte de service de la console (scanoria-bot, droits
#      réduits : dépôts et tickets) et leurs jetons ;
#   3. la console (tests/integration/tickets-live.test.ts, vrai PostgreSQL) :
#      résultat confirmé → ticket créé par le compte de service, résultat
#      semblable rattaché, ticket fermé dans la forge → webhook signé,
#      relecture et analyse de vérification, résultat corrigé commenté une
#      fois ; l'appliance ne ferme ni ne rouvre jamais un ticket ;
#   4. contrôle indépendant dans la forge : aucun ticket fermé par le compte
#      de service (historique des évènements) ;
#   5. nettoyage : conteneur, entrées /etc/hosts.
# Moteur : podman (CI) ; SCANORIA_ENGINE=docker pour une machine de développement.
# Dépendances : bash, openssl, curl, jq, podman, postgresql-16, node et webui/node_modules.

# shellcheck disable=SC2015
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "b42-live : root requis" >&2; exit 2; }
ENGINE=${SCANORIA_ENGINE:-podman}
for t in openssl curl jq node "$ENGINE"; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# Forgejo 17.0.2 (licence GPL-3.0-or-later), même empreinte que b34-live et b40-live.
FORGEJO_IMAGE=${SCANORIA_FORGEJO_IMAGE:-"codeberg.org/forgejo/forgejo@sha256:879f4f10a98e3e167b32cde5f7ae3af0163d50bfacf567559a27a0e95a95670c"}
CLI=${SCANORIA_FORGEJO_CLI:-forgejo}
NAME=scanoria-b42-forgejo
PORT=3000
TMP=$(mktemp -d)
HOSTS_MARK="# scanoria-b42"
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
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Scanoria b42 AC de test" -keyout ca.key -out ca.pem > /dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=forge.exemple.test" -keyout forge.key -out forge.csr > /dev/null 2>&1
printf 'subjectAltName=DNS:forge.exemple.test\nextendedKeyUsage=serverAuth\n' > forge.ext
openssl x509 -req -in forge.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile forge.ext -out forge.pem > /dev/null 2>&1
mkdir -p certs && cp forge.pem forge.key certs/ && chmod 755 certs && chmod 644 certs/*
printf '127.0.0.1 forge.exemple.test analyse.exemple.test %s\n' "$HOSTS_MARK" >> /etc/hosts
ok "AC jetable et certificat émis"

# --- 2. Forgejo ------------------------------------------------------------------------------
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
		-e "${prefix}__service__DISABLE_REGISTRATION=true"
		-e "${prefix}__repository__DEFAULT_BRANCH=main"
		-e "${prefix}__webhook__ALLOWED_HOST_LIST=loopback"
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
tok() { fj generate-access-token --username "$1" --token-name "b42-$1" --scopes "$2" --raw | tail -n 1; }
jq -n --arg admin "$(tok scanoria-admin all)" \
	--arg bot "$(tok scanoria-bot read:user,read:organization,write:repository,write:issue)" \
	'{admin: $admin, bot: $bot}' > "$TMP/tokens.json"
chmod 600 "$TMP/tokens.json"
[[ $(jq '[.[] | select(length >= 20)] | length' "$TMP/tokens.json") -eq 2 ]] && ok "comptes et jetons créés (compte de service à droits réduits)" || ko "jetons Forgejo"

# --- 3. Console contre le vrai Forgejo -------------------------------------------------------
if [[ -z "${DATABASE_URL:-}" ]]; then
	systemctl start postgresql.service
	# Mot de passe jetable, tiré à l'exécution.
	PGPW=$(openssl rand -hex 16)
	runuser -u postgres -- psql -X -q -c "ALTER USER postgres PASSWORD '$PGPW'" > /dev/null
	DATABASE_URL="postgres://postgres:$PGPW@127.0.0.1:5432/postgres"
fi
if (cd "$ROOT/webui" && DATABASE_URL="$DATABASE_URL" \
	SCANORIA_TICKETS_FORGEJO_URL="https://forge.exemple.test:$PORT" SCANORIA_TICKETS_CA="$TMP/ca.pem" SCANORIA_TICKETS_TOKENS="$TMP/tokens.json" \
	node_modules/.bin/vitest run --project server tests/integration/tickets-live.test.ts); then
	ok "console : ticket créé, semblable rattaché, fermeture → analyse de vérification, corrigé commenté une fois"
else
	ko "console contre le vrai Forgejo"
	"$ENGINE" logs "$NAME" 2>&1 | tail -n 40
fi

# --- 4. Contrôle indépendant dans la forge ----------------------------------------------------
ADMIN=$(jq -r .admin "$TMP/tokens.json")
api() { curl -sf -m 10 --noproxy "*" --cacert "$TMP/ca.pem" -H "Authorization: token $ADMIN" "https://forge.exemple.test:$PORT/api/v1$1"; }
if api "/repos/equipe/app/issues?state=all&type=issues&limit=50" > "$TMP/issues.json"; then
	n=$(jq length "$TMP/issues.json")
	[[ "$n" -ge 2 ]] && ok "tickets présents dans la forge ($n)" || ko "tickets attendus dans la forge (obtenu $n)"
	[[ $(jq '[.[] | select(.user.login != "scanoria-bot")] | length' "$TMP/issues.json") -eq 0 ]] && ok "tickets créés par le compte de service" || ko "auteur inattendu d'un ticket"
	closed_by_bot=0
	for num in $(jq -r '.[].number' "$TMP/issues.json"); do
		api "/repos/equipe/app/issues/$num/timeline" > "$TMP/tl.json" 2> /dev/null || echo '[]' > "$TMP/tl.json"
		c=$(jq '[.[] | select((.type == "close" or .type == "reopen") and .user.login == "scanoria-bot")] | length' "$TMP/tl.json")
		closed_by_bot=$((closed_by_bot + c))
	done
	[[ "$closed_by_bot" -eq 0 ]] && ok "aucun ticket fermé ni rouvert par l'appliance" || ko "ticket fermé ou rouvert par le compte de service ($closed_by_bot)"
else
	ko "lecture des tickets dans la forge"
fi

printf '\nb42-live : %d ok, %d échec(s)\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
