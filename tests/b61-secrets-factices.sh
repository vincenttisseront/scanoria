#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b61-secrets-factices — jeu gitleaks de base de l'appliance (1.1.25), sans root
# ni conteneur : rulesets.builtin charge « scanoria-base » (contrôles statiques,
# empreinte), le runner le retient sans jeu rattaché, jamais à la place d'un jeu
# rattaché, et le retire quand le dépôt a son .gitleaks.toml ; le banc d'essai le
# monte. Avec gitleaks dans le PATH (CI) : les jetons de démonstration d'un
# README, d'un script de démo ou d'un .env.example sont écartés des règles
# génériques, un jeton aléatoire et un jeton de fournisseur restent trouvés.
# Dépendances : bash, python3 ; gitleaks facultatif.

# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
BASE="$ROOT/src/rootfs/usr/lib/scanoria/rules/gitleaks/scanoria-base.toml"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root"
export SCANORIA_TEST_ROOT="$TMP/root"

ok() { echo + >> "$TMP/tally"; printf 'ok   %s\n' "$1"; }
ko() { echo - >> "$TMP/tally"; printf 'FAIL %s\n' "$1"; }
command -v python3 > /dev/null || { echo "outil manquant : python3" >&2; exit 2; }
report() {
	while IFS= read -r line; do
		case "$line" in
			"ok "*) ok "${line#ok }" ;;
			"ko "*) ko "${line#ko }" ;;
			*) printf '     %s\n' "$line" ;;
		esac
	done
}

if head -3 "$BASE" | grep -q 'AGPL-3.0-or-later'; then ok "jeu de base : en-tête SPDX AGPL"; else ko "jeu de base : en-tête SPDX absent"; fi
if grep -q '^useDefault = true' "$BASE"; then ok "jeu de base : reprend les règles par défaut de gitleaks"; else ko "jeu de base : useDefault absent"; fi

python3 -I -B - "$PYLIB" "$ROOT" << 'PYEOF' | report || ko "bloc Python interrompu"
import hashlib, os, sys, tempfile
sys.path.insert(0, sys.argv[1])
from scanoria import rulesets as rs, runner

def check(name, cond):
    print(("ok " if cond else "ko ") + name)

gl = {"id": "gitleaks", "scan": {"rulesets": {"engine": "gitleaks", "mount": "/rules", "env": "GITLEAKS_CONFIG"}}}
og = {"id": "opengrep", "scan": {"rulesets": {"engine": "opengrep", "mount": "/rules"}}}
b = rs.builtin(gl)
check("gitleaks : un seul jeu de base, scanoria-base v1", len(b) == 1 and b[0]["slug"] == "scanoria-base" and b[0]["version"] == 1)
check("empreinte du jeu de base = sha256 du fichier",
      b and b[0]["sha256"] == hashlib.sha256(open(os.path.join(sys.argv[2], "src/rootfs/usr/lib/scanoria/rules/gitleaks/scanoria-base.toml"), "rb").read()).hexdigest())
check("jeu de base : passe les contrôles statiques (aucune inclusion)", rs.check_content("gitleaks", b[0]["data"]) is not None)
check("autres moteurs : aucun jeu de base ici", rs.builtin(og) == [] and rs.builtin({"id": "bandit", "scan": {}}) == [])
check("variable GITLEAKS_CONFIG vers le jeu de base", rs.env_of(gl, b) == {"GITLEAKS_CONFIG": "/rules/scanoria-base/gitleaks.toml"})

attached = [{"slug": "maison", "engine": "gitleaks", "version": 2, "sha256": "a" * 64, "data": b"title='x'\n"}]
check("jeu rattaché : retenu seul, jamais remplacé", rs.with_builtin(gl, attached) == attached)
check("sans jeu rattaché : jeu de base", rs.with_builtin(gl, []) == b)
skip, rsets = runner.plan_rulesets({"id": "gitleaks", "version": "8.30.1"}, gl, "gitleaks", "8.30.1")
check("runner : plan sans jeu → scanoria-base", skip is None and [r["slug"] for r in rsets] == ["scanoria-base"])

d = tempfile.mkdtemp()
src = os.path.join(d, "src"); os.mkdir(src)
check("dépôt sans .gitleaks.toml : jeu de base gardé", rs.drop_builtin_for_repo(gl, b, src) == b)
open(os.path.join(src, ".gitleaks.toml"), "w").write("title='dépôt'\n")
check("dépôt avec .gitleaks.toml : jeu de base retiré (gitleaks lit celui du dépôt)", rs.drop_builtin_for_repo(gl, b, src) == [])
check("dépôt avec .gitleaks.toml : jeu rattaché jamais retiré", rs.drop_builtin_for_repo(gl, attached, src) == attached)
src2 = os.path.join(d, "src2"); os.mkdir(src2)
os.symlink("/etc/hostname", os.path.join(src2, ".gitleaks.toml"))
check("lien .gitleaks.toml : compté comme présent (l'outil décide, comme avant)", rs.drop_builtin_for_repo(gl, b, src2) == [])

ws = os.path.join(d, "ws"); os.mkdir(ws); os.mkdir(os.path.join(ws, "src"))
spec = {"rulesets": list(b)}
mounts, env = runner.ruleset_mount(ws, gl, spec)
staged = os.path.join(ws, "rules", "gitleaks", "scanoria-base", "gitleaks.toml")
check("runner : jeu de base déposé et monté sur /rules", mounts == [(os.path.join(ws, "rules", "gitleaks"), "/rules", "ro")]
      and open(staged, "rb").read() == b[0]["data"])
check("runner : GITLEAKS_CONFIG posée", env == {"GITLEAKS_CONFIG": "/rules/scanoria-base/gitleaks.toml"})
ws2 = os.path.join(d, "ws2"); os.mkdir(ws2); os.mkdir(os.path.join(ws2, "src"))
open(os.path.join(ws2, "src", ".gitleaks.toml"), "w").write("title='dépôt'\n")
spec2 = {"rulesets": list(b)}
mounts, env = runner.ruleset_mount(ws2, gl, spec2)
check("runner : dépôt configuré → /rules vide, aucune variable, plan sans jeu", env == {} and spec2["rulesets"] == []
      and os.listdir(os.path.join(ws2, "rules", "gitleaks")) == [])
PYEOF

# --- gitleaks réel (facultatif) -------------------------------------------------------------------
if command -v gitleaks > /dev/null && command -v jq > /dev/null; then
	mkdir -p "$TMP/scan/scripts"
	# Valeurs fausses, écrites pour ce test : aucune ne donne accès à rien. « @@ » est
	# retiré à l'écriture, pour que l'analyse gitleaks du dépôt Scanoria ne les voie pas.
	fake() { sed 's/@@//g' > "$1"; }
	fake "$TMP/scan/README.md" <<-'EOF'
	cu@@rl -H "Authorization: Bearer demo-token-lot4" https://api.exemple.test/v1
	cu@@rl -H "Authorization: Bearer ProductionSecretWord" https://api.exemple.test/v1
	cu@@rl -H "X-Api-Key: your-api-key-here" https://api.exemple.test/v1
	cu@@rl -H "Authorization: Bearer 8f3kQ2zP@@7vX9mL4tR6wY1bN5cJ0hG" https://api.exemple.test/v1
	EOF
	echo 'cu@@rl -H "Authorization: Bearer gh@@p_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5" https://api.exemple.test/v1' | fake "$TMP/scan/scripts/demo.sh"
	fake "$TMP/scan/.env.example" <<-'EOF'
	API_KEY=xxxxxxxxxxxxxxxxxxxx
	STRIPE_SECRET_KEY=sk_example_changeme1234567
	SECRET_KEY_ALPHABET=ABCDEFGHJKLM@@NPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789
	SERVICE_TOKEN=Qm9zP3kL@@8vN2xR7tZ4wJ6yB1
	EOF
	run() { gitleaks dir "$TMP/scan" --no-banner --redact --exit-code 0 --report-format json --report-path "$1" > /dev/null 2>&1; }
	run "$TMP/default.json"
	GITLEAKS_CONFIG="$BASE" run "$TMP/base.json"
	key() { jq -r '[.[] | "\(.RuleID) \(.File | sub(".*/scan/"; "")):\(.StartLine)"] | sort | join(",")' "$1"; }
	if [[ $(jq length "$TMP/default.json") -ge 6 ]]; then ok "gitleaks par défaut : les valeurs de démo sont signalées (point de départ)"
	else ko "gitleaks par défaut : $(key "$TMP/default.json")"; fi
	got=$(key "$TMP/base.json")
	want="curl-auth-header README.md:2,curl-auth-header README.md:4,curl-auth-header scripts/demo.sh:1,generic-api-key .env.example:4,github-pat scripts/demo.sh:1"
	if [[ $got == "$want" ]]; then ok "scanoria-base : démo, exemple et remplissage écartés ; jeton aléatoire, jeton de mots et jeton GitHub trouvés"
	else ko "scanoria-base : attendu $want, obtenu $got"; fi
	if jq -e 'all(.[]; .Secret == "REDACTED")' "$TMP/base.json" > /dev/null; then ok "sortie --redact : aucune valeur"; else ko "valeur présente dans la sortie"; fi
	GITLEAKS_CONFIG="$BASE" gitleaks dir "$ROOT/modules/gitleaks/testbed" --no-banner --redact --exit-code 0 --report-format json \
		--report-path "$TMP/tb.json" > /dev/null 2>&1
	if [[ $(jq '[.[] | select(.RuleID == "generic-api-key")] | length' "$TMP/tb.json") -ge 2 && $(jq '[.[] | select(.RuleID == "jwt")] | length' "$TMP/tb.json") -ge 1 ]]; then
		ok "banc d'essai F12 avec scanoria-base : attentes du manifeste tenues"
	else ko "banc d'essai : $(key "$TMP/tb.json")"; fi
else
	printf 'ignoré gitleaks absent : contrôle du jeu de base par le vrai moteur non lancé\n'
fi

PASS=$(grep -c '^+' "$TMP/tally" || true)
FAIL=$(grep -c '^-' "$TMP/tally" || true)
echo
echo "b61 : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
