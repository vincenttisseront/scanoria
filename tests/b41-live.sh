#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b41-live — notifications (0.9, F10) envoyées pour de vrai (job CI
# notify-live, machine de test root jetable) :
#   1. AC jetable, certificats de smtp.exemple.test et hooks.exemple.test ;
#   2. serveur SMTP de test Mailpit en conteneur (image épinglée par
#      empreinte) : STARTTLS EXIGÉ, authentification exigée, API en HTTPS ;
#   3. récepteur de webhooks HTTPS en conteneur (Python, image épinglée) qui
#      enregistre chaque requête et répond 500 aux deux premiers événements ;
#   4. la console (tests/integration/notify-live.test.ts, vrai PostgreSQL,
#      transports de production) : clair refusé, AC et mot de passe vérifiés,
#      bouton d'essai, envoi, relance après échec, déduplication ;
#   5. vérification indépendante : messages reçus par Mailpit (nombre,
#      destinataires, un seul Subject, aucun Bcc injecté, en-têtes
#      Auto-Submitted), signatures HMAC des webhooks recalculées avec le secret
#      montré une fois, corps canonique, une seule livraison réussie par
#      identifiant d'envoi ;
#   6. nettoyage : conteneurs, entrées /etc/hosts.
# Moteur : podman (CI) ; SCANORIA_ENGINE=docker pour une machine de développement.
# Dépendances : bash, openssl, curl, jq, python3, podman, postgresql-16, node et webui/node_modules.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

[[ "$(id -u)" -eq 0 ]] || { echo "b41-live : root requis" >&2; exit 2; }
ENGINE=${SCANORIA_ENGINE:-podman}
for t in openssl curl jq node python3 "$ENGINE"; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# Mailpit v1.33.1 (licence MIT), relevé le 2026-11-29 (publié le 2026-11-07).
MAILPIT_IMAGE=${SCANORIA_MAILPIT_IMAGE:-"mirror.gcr.io/axllent/mailpit@sha256:aef2aacc11f075ec0fb6874275ee4a421e688e11a96ebb296134d1735c7761ce"}
# Python 3.12-alpine (licence PSF-2.0), relevé le 2026-11-29 (publié le 2026-11-12).
PYTHON_IMAGE=${SCANORIA_PYTHON_IMAGE:-"mirror.gcr.io/library/python@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"}
SMTP_PORT=2587
API_PORT=8025
HOOK_PORT=8443
MAIL=scanoria-b41-mailpit
HOOK=scanoria-b41-hook
TMP=$(mktemp -d)
HOSTS_MARK="# scanoria-b41"
cleanup() {
	"$ENGINE" rm -f "$MAIL" "$HOOK" > /dev/null 2>&1 || true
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

# --- 1. AC et certificats jetables ----------------------------------------------------------
cd "$TMP"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Scanoria b41 AC de test" -keyout ca.key -out ca.pem > /dev/null 2>&1
for n in smtp hooks; do
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$n.exemple.test" -keyout "$n.key" -out "$n.csr" > /dev/null 2>&1
	printf 'subjectAltName=DNS:%s.exemple.test\nextendedKeyUsage=serverAuth\n' "$n" > "$n.ext"
	openssl x509 -req -in "$n.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$n.ext" -out "$n.pem" > /dev/null 2>&1
done
mkdir -p certs hook-data out && cp smtp.pem smtp.key hooks.pem hooks.key certs/ && chmod 755 certs hook-data && chmod 644 certs/*
printf '127.0.0.1 smtp.exemple.test hooks.exemple.test %s\n' "$HOSTS_MARK" >> /etc/hosts
ok "AC jetable et certificats émis"

# --- 2. Mailpit : STARTTLS et authentification exigés ---------------------------------------
SMTP_USER=scanoria
SMTP_PASSWORD=$(openssl rand -hex 16)
printf '%s:%s\n' "$SMTP_USER" "$SMTP_PASSWORD" > certs/smtp-auth
chmod 644 certs/smtp-auth
jq -n --arg user "$SMTP_USER" --arg password "$SMTP_PASSWORD" '{user: $user, password: $password}' > creds.json
chmod 600 creds.json
"$ENGINE" run -d --name "$MAIL" -p "127.0.0.1:$SMTP_PORT:1025" -p "127.0.0.1:$API_PORT:8025" -v "$TMP/certs:/certs:ro" \
	"$MAILPIT_IMAGE" --smtp-tls-cert /certs/smtp.pem --smtp-tls-key /certs/smtp.key --smtp-require-starttls \
	--smtp-auth-file /certs/smtp-auth --ui-tls-cert /certs/smtp.pem --ui-tls-key /certs/smtp.key \
	--disable-version-check --smtp-disable-rdns > /dev/null
api() { curl -sS --fail --noproxy '*' --cacert "$TMP/ca.pem" "https://smtp.exemple.test:$API_PORT/api/v1/$1"; }
for _ in $(seq 1 60); do api info > /dev/null 2>&1 && break; sleep 1; done
api info > /dev/null 2>&1 && ok "Mailpit démarré (STARTTLS exigé, API HTTPS)" || { ko "Mailpit"; "$ENGINE" logs "$MAIL" | tail -n 20; }

# --- 3. Récepteur de webhooks HTTPS --------------------------------------------------------
cat > hook-data/receiver.py <<'PY'
import http.server, json, ssl, threading
FAIL_FIRST = 2
lock = threading.Lock()
state = {"events": 0}
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(min(n, 1 << 20)).decode("utf-8", "replace")
        event = self.headers.get("X-Scanoria-Event", "")
        with lock:
            fail = event != "notification.test" and state["events"] < FAIL_FIRST
            if event != "notification.test":
                state["events"] += 1
            code = 500 if fail else 204
            with open("/data/requests.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps({"code": code, "path": self.path, "headers": {k: v for k, v in self.headers.items()}, "body": body}) + "\n")
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *a):
        pass
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain("/certs/hooks.pem", "/certs/hooks.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
"$ENGINE" run -d --name "$HOOK" -p "127.0.0.1:$HOOK_PORT:8443" -v "$TMP/certs:/certs:ro" -v "$TMP/hook-data:/data" \
	-e PYTHONDONTWRITEBYTECODE=1 "$PYTHON_IMAGE" python3 -I /data/receiver.py > /dev/null
for _ in $(seq 1 30); do curl -s -o /dev/null --noproxy '*' --cacert "$TMP/ca.pem" -X GET "https://hooks.exemple.test:$HOOK_PORT/" 2> /dev/null && break; sleep 1; done
curl -s -o /dev/null --noproxy '*' --cacert "$TMP/ca.pem" "https://hooks.exemple.test:$HOOK_PORT/" && ok "récepteur de webhooks HTTPS démarré" || { ko "récepteur de webhooks"; "$ENGINE" logs "$HOOK" | tail -n 20; }

# --- 4. Console : envois réels ----------------------------------------------------------------
if [[ -z "${DATABASE_URL:-}" ]]; then
	systemctl start postgresql.service
	PG_PASSWORD=$(openssl rand -hex 16)
	runuser -u postgres -- psql -X -q -c "ALTER USER postgres PASSWORD '$PG_PASSWORD'" > /dev/null
	DATABASE_URL="postgres://postgres:$PG_PASSWORD@127.0.0.1:5432/postgres"
fi
if (cd "$ROOT/webui" && DATABASE_URL="$DATABASE_URL" \
	SCANORIA_NOTIFY_SMTP="smtp.exemple.test:$SMTP_PORT" SCANORIA_NOTIFY_HOOK="https://hooks.exemple.test:$HOOK_PORT/scanoria" \
	SCANORIA_NOTIFY_CA="$TMP/ca.pem" SCANORIA_NOTIFY_CREDS="$TMP/creds.json" SCANORIA_NOTIFY_OUT="$TMP/out" \
	node_modules/.bin/vitest run --project server tests/integration/notify-live.test.ts); then
	ok "console : clair refusé, AC et mot de passe vérifiés, envoi, relance, déduplication"
else
	ko "console contre les vrais serveurs"
	"$ENGINE" logs "$MAIL" 2>&1 | tail -n 20
fi

# --- 5. Vérification indépendante -------------------------------------------------------------
api messages > messages.json || echo '{}' > messages.json
# Messages attendus : essai (à l'administrateur qui clique), scan.failed (adresse fixe du canal), appliance.alert (administrateur, abonnement par défaut).
expect "Mailpit : trois messages reçus" "$(jq '.total // 0' messages.json)" 3
expect "Mailpit : destinataires" "$(jq -r '[.messages[]?.To[]?.Address] | sort | join(",")' messages.json)" "live-admin@exemple.test,live-admin@exemple.test,secu@exemple.test"
expect "Mailpit : expéditeur" "$(jq -r '[.messages[]?.From.Address] | unique | join(",")' messages.json)" "scanoria@exemple.test"
bcc=0
subjects_ok=1
for id in $(jq -r '.messages[]?.ID' messages.json); do
	raw=$(curl -sS --fail --noproxy '*' --cacert "$TMP/ca.pem" "https://smtp.exemple.test:$API_PORT/api/v1/message/$id/raw" || true)
	head=$(printf '%s' "$raw" | sed '/^\r\{0,1\}$/q')
	[[ $(printf '%s\n' "$head" | grep -ci '^subject:') -eq 1 ]] || subjects_ok=0
	printf '%s\n' "$head" | grep -qi '^bcc:' && bcc=1 || true
	printf '%s\n' "$head" | grep -qi '^auto-submitted: auto-generated' || subjects_ok=0
done
expect "courriels : un seul Subject, Auto-Submitted présent" "$subjects_ok" 1
expect "courriels : aucun Bcc injecté par le titre" "$bcc" 0
expect "courriels : aucun envoi en clair accepté (STARTTLS exigé)" "$(jq '[.messages[]? | select(.Subject | test("Clair"))] | length' messages.json)" 0

if [[ -s out/webhook-secret && -s hook-data/requests.jsonl ]]; then
	python3 -I - out/webhook-secret hook-data/requests.jsonl > hook-results.txt <<'PY' || true
import hashlib, hmac, json, sys
secret = open(sys.argv[1], encoding="utf-8").read().strip().encode()
reqs = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8") if l.strip()]
bad = canon = 0
ok_by_delivery = {}
codes = []
for r in reqs:
    h = {k.lower(): v for k, v in r["headers"].items()}
    want = "sha256=" + hmac.new(secret, (h["x-scanoria-timestamp"] + "." + r["body"]).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, h.get("x-scanoria-signature", "")):
        bad += 1
    if json.dumps(json.loads(r["body"]), sort_keys=True, separators=(",", ":"), ensure_ascii=False) != r["body"]:
        canon += 1
    codes.append(f'{h["x-scanoria-event"]}:{r["code"]}')
    if r["code"] == 204:
        ok_by_delivery[h["x-scanoria-delivery"]] = ok_by_delivery.get(h["x-scanoria-delivery"], 0) + 1
print("bad-signatures", bad)
print("non-canonical", canon)
print("codes", ",".join(codes))
print("max-ok-per-delivery", max(ok_by_delivery.values() or [0]))
print("same-delivery-retried", int(len({json.loads(r["body"])["delivery"] for r in reqs if r["code"] == 500}) == 1))
PY
	w() { awk -v k="$1" '$1 == k { print $2 }' hook-results.txt; }
	expect "webhooks : toutes les signatures recalculées avec le secret" "$(w bad-signatures)" 0
	expect "webhooks : corps canoniques" "$(w non-canonical)" 0
	expect "webhooks : essai, deux échecs, relance réussie, alerte" "$(w codes)" "notification.test:204,scan.failed:500,scan.failed:500,scan.failed:204,appliance.alert:204"
	expect "webhooks : une seule livraison réussie par envoi (déduplication)" "$(w max-ok-per-delivery)" 1
	expect "webhooks : la relance reprend le même envoi" "$(w same-delivery-retried)" 1
else
	ko "webhooks : secret ou requêtes absents"
fi
grep -q "$SMTP_PASSWORD" hook-data/requests.jsonl 2> /dev/null && ko "mot de passe SMTP dans un webhook" || ok "mot de passe SMTP jamais transmis au webhook"

echo "b41-live : $PASS ok, $FAIL échec(s)"
[[ $FAIL -eq 0 ]]
