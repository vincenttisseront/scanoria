#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b70-validite-secrets — Q6 (1.6.3), module secret-check, sans root ni conteneur.
# Outil scan-tools/secret-check lancé comme dans le module (python3 -I) :
#   - banc d'essai identique à modules/secret-check/tests/recorded.sarif ;
#   - sommes de contrôle des jetons GitHub et npm, calculées ici à part ;
#   - clés Stripe, clé OpenSSH chiffrée ou non, certificat d'une autre clé ;
#   - jamais la valeur, un extrait ni une revendication dans la sortie ;
#   - liens symboliques, fichiers piégés, dates hors bornes, noms hostiles ;
#   - temps borné, arguments invalides refusés.
# Aucun secret d'apparence réelle n'est écrit ici : tout est tiré à l'exécution.
# Dépendances : bash, python3 (≥ 3.10), jq, openssl.

# shellcheck disable=SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TOOL="$ROOT/src/rootfs/usr/lib/scanoria/scan-tools/secret-check/secret_check.py"
TB="$ROOT/modules/secret-check/testbed"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for t in python3 jq openssl; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}
run_tool() {
	(cd "$TMP" && python3 -I -c 'import importlib.util, sys
spec = importlib.util.spec_from_file_location("secret_check", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
sys.exit(m.run(*sys.argv[2:]) if len(sys.argv) == 4 else 2)' "$TOOL" "$@")
}
# « règle fichier:ligne état [date] », dans l'ordre de la sortie.
facts() {
	jq -r '.runs[0].results[] | [(.ruleId | sub("secret-check/"; "")), (.locations[0].physicalLocation
		| "\(.artifactLocation.uri):\(.region.startLine)"), .properties.state, (.properties.expires_at // empty)] | join(" ")' "$1"
}
has() { grep -qxF -- "$2" <<< "$1" && ok "$3" || ko "$3 (absent : $2)"; }

# --- 1. Banc d'essai --------------------------------------------------------------------------
mkdir -p "$TMP/out" "$TMP/c"
O="$TMP/out/tb.sarif"
run_tool "$TB" "$O" > "$TMP/tb.log"
if diff <(jq -S . "$O") <(jq -S . "$ROOT/modules/secret-check/tests/recorded.sarif") > "$TMP/diff.txt"; then
	ok "banc d'essai : sortie identique à recorded.sarif"
else ko "banc d'essai : sortie différente de recorded.sarif ($(head -c 600 "$TMP/diff.txt"))"; fi
expect "faits « informational » sans gravité" "$(jq -r '[.runs[0].results[] | "\(.kind)/\(.level)"] | unique | join(",")' "$O")" informational/none

# --- 2. Jetons, clés et certificats tirés à l'exécution ---------------------------------------
python3 -I - "$TMP/c" "$TMP/valeurs" <<-'EOF'
	import base64, json, os, secrets, string, sys, zlib
	root, values = sys.argv[1:]
	AL = string.digits + string.ascii_uppercase + string.ascii_lowercase
	def crc(s):
	    n = zlib.crc32(s.encode())
	    return "".join(AL[n // 62 ** i % 62] for i in range(5, -1, -1))
	rnd = lambda n: "".join(secrets.choice(AL) for _ in range(n))
	b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
	jwt = lambda p, h=None: "%s.%s.%s" % (b(h or {"alg": "RS256"}), b(p), secrets.token_urlsafe(40))
	r1, r2 = rnd(30), rnd(30)
	bad = "000000" if crc(r2) != "000000" else "000001"
	lines = {
	    "bon": "ghp_" + r1 + crc(r1), "faux": "gho_" + r2 + bad, "npm": "npm_" + r1 + crc(r1),
	    "long": "ghs_" + rnd(120), "colle": "x_ghp_" + r1 + crc(r1),
	    "stripe-test": "sk_" + "test_" + rnd(24), "stripe-pub": "pk_" + "live_" + rnd(24), "stripe-vrai": "sk_" + "live_" + rnd(24),
	    "jwt-expire": jwt({"exp": 1600000000, "email": "personne@exemple.test"}), "jwt-ms": jwt({"exp": 1600000000000}),
	    "jwt-texte": jwt({"exp": "demain"}), "jwt-bool": jwt({"exp": True}), "pas-jwt": jwt({"exp": 1}, {"typ": "JWT"}),
	}
	with open(root + "/app.env", "w") as f:
	    for k, v in lines.items():
	        f.write("%s=%s\n" % (k.upper(), v))
	with open(values, "w") as f:
	    f.write("\n".join(list(lines.values()) + ["personne@exemple.test", "RS256"]))
	# Format OpenSSH : seul l'en-tête compte, le nom du chiffre y figure en clair.
	for name, cipher in (("ssh-claire", b"none"), ("ssh-chiffree", b"aes256-ctr")):
	    raw = b"openssh-key-v1\0" + len(cipher).to_bytes(4, "big") + cipher + secrets.token_bytes(200)
	    with open(root + "/" + name, "w") as f:
	        f.write("-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + base64.encodebytes(raw).decode() + "-----END OPENSSH " + "PRIVATE KEY-----\n")
	# Nom de fichier hostile, contenu piégé, imbrication extrême.
	with open(root + "/a b\n<x>.env", "w") as f:
	    f.write(jwt({"exp": 1600000000}) + "\n")
	deep = base64.urlsafe_b64encode(b"{\"a\":" + b"[" * 9000).rstrip(b"=").decode()
	with open(root + "/piege.txt", "w") as f:
	    f.write("eyJ" + "A" * 3000000 + "\n" + b({"alg": "x"}) + "." + deep + ".x\n")
	EOF
mkdir -p "$TMP/c/tls" "$TMP/c/autre"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$TMP/c/tls/cle.pem" -out "$TMP/c/tls/a.crt" -days 10 -subj /CN=a.exemple.test 2> /dev/null
openssl req -x509 -key "$TMP/c/tls/cle.pem" -out "$TMP/c/tls/b.crt" -days 400 -subj /CN=a.exemple.test 2> /dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$TMP/c/autre/cle.pem" -out /dev/null -days 10 -subj /CN=b.exemple.test 2> /dev/null
cp "$TMP/c/tls/a.crt" "$TMP/c/autre/a.crt"
openssl genpkey -algorithm ED25519 -out "$TMP/c/tls/seule.key" 2> /dev/null
openssl pkcs8 -topk8 -v2 aes-256-cbc -passout pass:essai -in "$TMP/c/tls/seule.key" -out "$TMP/c/tls/chiffree.key"
ln -s /etc/passwd "$TMP/c/lien.env"
ln -s "$TMP/c/tls" "$TMP/c/lien-dossier"
mkfifo "$TMP/c/tube.pem"

start=$SECONDS
run_tool "$TMP/c" "$TMP/out/c.sarif" > "$TMP/c.log"
el=$((SECONDS - start))
[[ "$el" -le 20 ]] && ok "fichiers piégés : $el s (≤ 20 s)" || ko "fichiers piégés : $el s"
F=$(facts "$TMP/out/c.sarif")
# Corps d'un jeton d'exemple largement publié et sa somme : preuve que le calcul est celui de GitHub.
expect "somme de contrôle : vecteur public" "$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import secret_check as s; print(s.checksum(b"zQWBuTSOoRi4A9sp" + b"HcVY5ncnsDkxkJ").decode())' "$(dirname "$TOOL")")" "0mLq""17"
has "$F" "github app.env:1 checksum-ok" "jeton GitHub, somme juste"
has "$F" "github app.env:2 checksum-bad" "jeton GitHub, somme fausse"
has "$F" "npm app.env:3 checksum-ok" "jeton npm, somme juste"
has "$F" "stripe app.env:6 test" "clé Stripe de test"
has "$F" "stripe app.env:7 public" "clé Stripe publiable"
has "$F" "jwt app.env:9 expires 2020-09-13T12:26:40Z" "JWT : date d'expiration"
expect "forme longue, jeton collé, clé Stripe réelle, dates illisibles ou hors bornes, en-tête sans alg : rien" \
	"$(grep -cE ' app.env:(4|5|8|10|11|12|13) ' <<< "$F" || true)" 0
has "$F" "private-key ssh-chiffree:1 encrypted" "clé OpenSSH chiffrée"
has "$F" "private-key tls/chiffree.key:1 encrypted" "clé PKCS#8 chiffrée"
grep -q "tls/seule.key" <<< "$F" && ko "clé sans certificat : un état inventé" || ok "clé sans certificat ni phrase de passe : rien (inconnu)"
grep -q "ssh-claire" <<< "$F" && ko "clé OpenSSH en clair : un état inventé" || ok "clé OpenSSH en clair : rien"
END=$(date -u -d "$(openssl x509 -in "$TMP/c/tls/b.crt" -noout -enddate | cut -d= -f2)" +%Y-%m-%dT%H:%M:%SZ)
has "$F" "private-key tls/cle.pem:1 certificate $END" "clé et ses deux certificats : le plus tardif"
grep -q "autre/" <<< "$F" && ko "certificat d'une autre clé pris en compte" || ok "certificat d'une autre clé : ignoré"
has "$F" "jwt a%20b%0A%3Cx%3E.env:1 expires 2020-09-13T12:26:40Z" "nom de fichier hostile encodé"
grep -q "lien" <<< "$F" && ko "lien symbolique suivi" || ok "liens symboliques et tube nommé : jamais lus"
leak=0
while IFS= read -r v; do
	for p in $(tr '.' ' ' <<< "$v") "$v"; do
		[[ ${#p} -ge 12 ]] && grep -qF -- "${p:0:12}" "$TMP/out/c.sarif" "$TMP/c.log" && leak=1
	done
done < "$TMP/valeurs"
grep -qE 'RS256|personne@' "$TMP/out/c.sarif" && leak=1
expect "ni valeur, ni extrait, ni revendication dans la sortie ou le journal" "$leak" 0
run_tool "$TMP/c" "$TMP/out/c2.sarif" > /dev/null
cmp -s "$TMP/out/c.sarif" "$TMP/out/c2.sarif" && ok "sortie déterministe" || ko "sortie non déterministe"

# --- 3. Bornes et point d'entrée --------------------------------------------------------------
mkdir -p "$TMP/n"
python3 -I -c 'import sys
open(sys.argv[1], "w").write("AKIAABCDEFGHIEXAMPLE\n" * 5000)' "$TMP/n/x.txt"
run_tool "$TMP/n" "$TMP/out/n.sarif" > /dev/null
expect "au plus 200 faits par fichier, troncature dite" \
	"$(jq -c '[(.runs[0].results | length), .runs[0].properties["scanoria/secret-check"].truncated]' "$TMP/out/n.sarif")" "[200,true]"
rc=0; run_tool "$TMP/absent" "$TMP/out/x.sarif" > /dev/null 2>&1 || rc=$?
expect "sources absentes : refusé (code 2)" "$rc" 2
for args in "" "$TB $TMP/out/y.sarif" "/src /tmp/y.sarif" "/src /out/../etc/y.sarif" "/src /out/y.txt" "/etc /out/y.sarif"; do
	rc=0
	# shellcheck disable=SC2086
	(cd "$TMP" && python3 -I "$TOOL" $args) > /dev/null 2>&1 || rc=$?
	expect "point d'entrée : « $args » refusé (code 2)" "$rc" 2
done

echo
echo "b70-validite-secrets : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
