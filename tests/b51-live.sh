#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b51-live — identité de la console (1.0, chantier A) contre de vrais serveurs
# (job CI identity-live, machine de test root jetable) :
#   1. AC jetable, certificats de ldap.exemple.test et idp.exemple.test ; les
#      deux noms résolvent vers l'adresse privée de la machine (jamais le
#      bouclage, que la console refuse) ;
#   2. OpenLDAP (paquet slapd) en LDAPS SEULEMENT, overlay memberOf, comptes
#      et groupes d'essai, mots de passe tirés au hasard ; aucun port LDAP en
#      clair ;
#   3. Dex en conteneur (image épinglée par empreinte), adossé au même
#      annuaire, client confidentiel scanoria ;
#   4. la console (tests/integration/auth-ext-live.test.ts, vrai PostgreSQL,
#      vrai client LDAP, vrai transport HTTPS) : LDAP en clair et certificat
#      non reconnu refusés, injection neutralisée, rôles par groupe, rôle relu,
#      synchronisation, parcours OIDC complet chez Dex, rejeu refusé ;
#   5. vérification indépendante : journal de slapd (filtres échappés), journal
#      de la console sans aucun mot de passe ;
#   6. nettoyage : slapd, conteneur, entrées /etc/hosts.
# Moteur : podman (CI) ; SCANORIA_ENGINE=docker pour une machine de développement.
# Dépendances : bash, openssl, curl, jq, slapd, ldap-utils, podman, postgresql-16, node et webui/node_modules.

# shellcheck disable=SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

[[ "$(id -u)" -eq 0 ]] || { echo "b51-live : root requis" >&2; exit 2; }
ENGINE=${SCANORIA_ENGINE:-podman}
for t in openssl curl jq node slapd slappasswd ldapadd ldapsearch "$ENGINE"; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# Dex v2.46.1 (licence Apache-2.0), relevé le 2026-11-30 (publié le 2026-10-21).
DEX_IMAGE=${SCANORIA_DEX_IMAGE:-"mirror.gcr.io/dexidp/dex@sha256:65b72ca0f4b0bf6d4ada84ec21da8851782563404ac7b8f926923d27ceced9ab"}
LDAP_PORT=6636
DEX_PORT=5556
DEX=scanoria-b51-dex
BASE="dc=exemple,dc=test"
TMP=$(mktemp -d)
HOSTS_MARK="# scanoria-b51"
SLAPD_PID=""
cleanup() {
	[[ -n "$SLAPD_PID" ]] && kill "$SLAPD_PID" 2> /dev/null || true
	"$ENGINE" rm -f "$DEX" > /dev/null 2>&1 || true
	sed -i "/$HOSTS_MARK\$/d" /etc/hosts || true
	rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }

# Adresse privée de la machine (la console refuse le bouclage, comme en production).
ADDR=${SCANORIA_B51_ADDR:-$(hostname -I | tr ' ' '\n' | grep -Ev '^(127\.|169\.254\.|$)' | grep -v ':' | head -n 1)}
[[ -n "$ADDR" ]] || { echo "b51-live : aucune adresse IPv4 hors bouclage" >&2; exit 2; }

# --- 1. AC et certificats jetables ----------------------------------------------------------
cd "$TMP"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Scanoria b51 AC de test" -keyout ca.key -out ca.pem > /dev/null 2>&1
for n in ldap idp; do
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$n.exemple.test" -keyout "$n.key" -out "$n.csr" > /dev/null 2>&1
	printf 'subjectAltName=DNS:%s.exemple.test\nextendedKeyUsage=serverAuth\n' "$n" > "$n.ext"
	openssl x509 -req -in "$n.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$n.ext" -out "$n.pem" > /dev/null 2>&1
done
mkdir -p certs slapd/db dex out && cp ca.pem idp.pem idp.key certs/ && chmod 755 certs dex && chmod 644 certs/*
printf '%s ldap.exemple.test idp.exemple.test %s\n' "$ADDR" "$HOSTS_MARK" >> /etc/hosts
printf '127.0.0.1 localhost\n%s ldap.exemple.test idp.exemple.test\n' "$ADDR" > dex/hosts
chmod 644 dex/hosts
ok "AC jetable et certificats émis (noms vers $ADDR)"

# --- 2. OpenLDAP en LDAPS seulement -----------------------------------------------------------
pw() { openssl rand -hex 16; }
ROOT_PW=$(pw)
BIND_PW=$(pw)
declare -A PW=([alice]="$(pw)" [bob]="$(pw)" [eve]="$(pw)" [henri]="$(pw)" [claire]="$(pw)")
MODULES=/usr/lib/ldap
cat > slapd/slapd.conf <<EOF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/schema/nis.schema
modulepath $MODULES
moduleload back_mdb
moduleload memberof
pidfile $TMP/slapd/slapd.pid
TLSCACertificateFile $TMP/ca.pem
TLSCertificateFile $TMP/ldap.pem
TLSCertificateKeyFile $TMP/ldap.key
disallow bind_anon
require authc
loglevel stats
database mdb
maxsize 104857600
suffix "$BASE"
rootdn "cn=admin,$BASE"
rootpw $(slappasswd -s "$ROOT_PW")
directory $TMP/slapd/db
overlay memberof
memberof-group-oc groupOfNames
memberof-member-ad member
memberof-memberof-ad memberOf
memberof-refint true
access to attrs=userPassword by self auth by anonymous auth by * none
access to * by dn.exact="cn=scanoria,ou=services,$BASE" read by self read by * none
EOF
# Copie du binaire : le profil AppArmor de /usr/sbin/slapd (Ubuntu) interdit les fichiers de ce
# dossier jetable ; la machine de test n'a pas à modifier sa politique AppArmor pour autant.
cp "$(command -v slapd)" "$TMP/slapd/slapd-b51"
"$TMP/slapd/slapd-b51" -f "$TMP/slapd/slapd.conf" -h "ldaps://$ADDR:$LDAP_PORT/" -d stats > slapd/slapd.log 2>&1 &
SLAPD_PID=$!
export LDAPTLS_CACERT="$TMP/ca.pem"
for _ in $(seq 1 30); do ldapsearch -x -H "ldaps://ldap.exemple.test:$LDAP_PORT" -D "cn=admin,$BASE" -w "$ROOT_PW" -b "$BASE" -s base > /dev/null 2>&1 && break; sleep 1; done
{
	printf 'dn: %s\nobjectClass: dcObject\nobjectClass: organization\ndc: exemple\no: Exemple\n\n' "$BASE"
	for ou in personnes services groupes; do printf 'dn: ou=%s,%s\nobjectClass: organizationalUnit\nou: %s\n\n' "$ou" "$BASE" "$ou"; done
	printf 'dn: cn=scanoria,ou=services,%s\nobjectClass: inetOrgPerson\ncn: scanoria\nsn: service\nuserPassword: %s\n\n' "$BASE" "$BIND_PW"
	for u in alice bob eve henri claire; do
		printf 'dn: uid=%s,ou=personnes,%s\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s\nsn: %s\nmail: %s@exemple.test\nuserPassword: %s\n\n' "$u" "$BASE" "$u" "${u^}" "$u" "$u" "${PW[$u]}"
	done
	printf 'dn: cn=scanoria-admins,ou=groupes,%s\nobjectClass: groupOfNames\ncn: scanoria-admins\nmember: uid=alice,ou=personnes,%s\n\n' "$BASE" "$BASE"
	printf 'dn: cn=scanoria-ops,ou=groupes,%s\nobjectClass: groupOfNames\ncn: scanoria-ops\nmember: uid=bob,ou=personnes,%s\nmember: uid=henri,ou=personnes,%s\nmember: uid=claire,ou=personnes,%s\n\n' "$BASE" "$BASE" "$BASE" "$BASE"
} > data.ldif
if ldapadd -x -H "ldaps://ldap.exemple.test:$LDAP_PORT" -D "cn=admin,$BASE" -w "$ROOT_PW" -f data.ldif > /dev/null; then
	ok "OpenLDAP démarré en LDAPS, comptes et groupes chargés"
else
	ko "OpenLDAP"
	tail -n 30 slapd/slapd.log
fi
got=$(ldapsearch -x -LLL -H "ldaps://ldap.exemple.test:$LDAP_PORT" -D "cn=scanoria,ou=services,$BASE" -w "$BIND_PW" -b "ou=personnes,$BASE" "(uid=alice)" memberOf 2> /dev/null | awk '/^memberOf:/ {print $2}' || true)
[[ "$got" == "cn=scanoria-admins,ou=groupes,$BASE" ]] && ok "overlay memberOf actif (compte de liaison)" || ko "memberOf : « $got »"
ldapsearch -x -H "ldaps://ldap.exemple.test:$LDAP_PORT" -b "$BASE" "(uid=alice)" > /dev/null 2>&1 && ko "recherche anonyme admise" || ok "recherche anonyme refusée"
ldapsearch -x -H "ldap://ldap.exemple.test:$LDAP_PORT" -b "$BASE" -s base > /dev/null 2>&1 && ko "LDAP en clair servi" || ok "aucun LDAP en clair sur le port de l'annuaire"

# --- 3. Dex adossé à l'annuaire ---------------------------------------------------------------
CLIENT_SECRET=$(pw)
cat > dex/config.yaml <<EOF
issuer: https://idp.exemple.test:$DEX_PORT/dex
storage:
  type: memory
web:
  https: 0.0.0.0:$DEX_PORT
  tlsCert: /certs/idp.pem
  tlsKey: /certs/idp.key
oauth2:
  skipApprovalScreen: true
  responseTypes: [code]
enablePasswordDB: false
staticClients:
  - id: scanoria
    name: Scanoria
    secret: $CLIENT_SECRET
    redirectURIs: ["https://analyse.exemple.test/api/auth/oidc/callback"]
connectors:
  - type: ldap
    id: ldap
    name: Annuaire
    config:
      host: ldap.exemple.test:$LDAP_PORT
      rootCA: /certs/ca.pem
      bindDN: cn=scanoria,ou=services,$BASE
      bindPW: $BIND_PW
      usernamePrompt: Identifiant
      userSearch:
        baseDN: ou=personnes,$BASE
        filter: "(objectClass=inetOrgPerson)"
        username: uid
        idAttr: uid
        emailAttr: mail
        nameAttr: cn
        preferredUsernameAttr: uid
      groupSearch:
        baseDN: ou=groupes,$BASE
        filter: "(objectClass=groupOfNames)"
        userMatchers:
          - userAttr: DN
            groupAttr: member
        nameAttr: cn
EOF
chmod 644 dex/config.yaml
"$ENGINE" run -d --name "$DEX" --network host -v "$TMP/certs:/certs:ro" -v "$TMP/dex/config.yaml:/etc/dex/b51.yaml:ro" \
	-v "$TMP/dex/hosts:/etc/hosts:ro" "$DEX_IMAGE" dex serve /etc/dex/b51.yaml > /dev/null
DISCOVERY="https://idp.exemple.test:$DEX_PORT/dex/.well-known/openid-configuration"
for _ in $(seq 1 60); do curl -sf --noproxy '*' --cacert ca.pem "$DISCOVERY" > discovery.json 2> /dev/null && break; sleep 1; done
if jq -e '.code_challenge_methods_supported | index("S256")' discovery.json > /dev/null 2>&1; then
	ok "Dex démarré (découverte HTTPS, PKCE S256)"
else
	ko "Dex"
	"$ENGINE" logs "$DEX" 2>&1 | tail -n 30
fi

# --- 4. Console contre les vrais serveurs -----------------------------------------------------
jq -n --arg ldap "ldaps://ldap.exemple.test:$LDAP_PORT" --arg issuer "https://idp.exemple.test:$DEX_PORT/dex" \
	--arg ca "$TMP/ca.pem" --arg base "$BASE" --arg bind_pw "$BIND_PW" --arg root_pw "$ROOT_PW" --arg secret "$CLIENT_SECRET" \
	--arg alice "${PW[alice]}" --arg bob "${PW[bob]}" --arg eve "${PW[eve]}" --arg henri "${PW[henri]}" --arg claire "${PW[claire]}" \
	--arg out "$TMP/out/results.json" \
	'{ldap_url: $ldap, issuer: $issuer, ca_file: $ca, base: $base, bind_dn: ("cn=scanoria,ou=services," + $base), bind_password: $bind_pw,
	  root_dn: ("cn=admin," + $base), root_password: $root_pw, client_id: "scanoria", client_secret: $secret,
	  passwords: {alice: $alice, bob: $bob, eve: $eve, henri: $henri, claire: $claire}, out: $out}' > live.json
chmod 600 live.json
if [[ -z "${DATABASE_URL:-}" ]]; then
	systemctl start postgresql.service
	PG_PASSWORD=$(pw)
	runuser -u postgres -- psql -X -q -c "ALTER USER postgres PASSWORD '$PG_PASSWORD'" > /dev/null
	DATABASE_URL="postgres://postgres:$PG_PASSWORD@127.0.0.1:5432/postgres"
fi
if (cd "$ROOT/webui" && DATABASE_URL="$DATABASE_URL" SCANORIA_IDP_LIVE="$TMP/live.json" \
	node_modules/.bin/vitest run --project server tests/integration/auth-ext-live.test.ts) > console.log 2>&1; then
	ok "console : LDAPS et OIDC réels (refus, rôles, rôle relu, synchronisation, parcours Dex, rejeu)"
else
	ko "console contre les vrais serveurs"
fi
grep -E '✓|×|FAIL|Error|expected' console.log | head -n 60 || true

# --- 5. Vérification indépendante -------------------------------------------------------------
[[ -s out/results.json ]] && jq -e '.no_secret == true and .oidc_login.claire == "operator" and .tls_refused == "E_IDP_TLS"' out/results.json > /dev/null \
	&& ok "résultats de la console complets" || ko "résultats : $(cat out/results.json 2> /dev/null || echo absents)"
leak=0
for s in "$BIND_PW" "$CLIENT_SECRET" "${PW[@]}"; do grep -qF "$s" console.log && leak=1; done
[[ "$leak" -eq 0 ]] && ok "journal de la console : aucun mot de passe ni secret" || ko "un secret apparaît dans le journal de la console"
# Filtres d'injection reçus échappés par slapd (« * » devient \2a), jamais un joker.
if grep -qi 'uid=\\2a)' slapd/slapd.log && grep -qi 'uid=alice\\29\\28uid=' slapd/slapd.log && ! grep -qE 'filter="\(&.*\(uid=\*\)' slapd/slapd.log; then
	ok "slapd : identifiants hostiles reçus échappés (aucun joker)"
else
	ko "slapd : filtre non échappé"
	grep 'SRCH base' slapd/slapd.log | grep -F "\\" | tail -n 10 || true
fi

printf '\nb51-live : %d ok, %d échec(s)\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
