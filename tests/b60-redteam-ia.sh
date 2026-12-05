#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b60 — modules de red team par IA (K12 et suivants), sans conteneur ni réseau :
#   - manifestes et Containerfile conformes, relais IA seulement, lancement
#     selon le contenu (V6), image en attente ou épinglée, licence, verrou à
#     empreintes, aucun autre fournisseur de modèle prévu ;
#   - openant (K12) : sortie enregistrée → SARIF identique à l'enregistrement,
#     attentes du banc d'essai, reprise des unités jugées à l'échéance,
#     chemins hors du dépôt écartés, arguments refusés, sans relais = panne
#     d'infrastructure (code 3), puis l'enveloppe de bout en bout avec des
#     paquets openai et OpenAnt de substitution : configuration limitée au
#     relais, clés étrangères retirées, outils retirés, réponse nettoyée,
#     longueur et délai bornés, jamais de test dynamique ni de niveau codeql,
#     banc d'essai réduit à l'étape 1, échéance, appels tous en échec.
# La vraie exécution dans l'image confinée est dans tests/b36-live.sh.
# Dépendances : bash, python3, python3-yaml, python3-jsonschema, jq.

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TOOLS="$ROOT/src/rootfs/usr/lib/scanoria/scan-tools"
MODCHECK="$ROOT/tests/lib/modcheck.py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for t in python3 jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}
yq() { python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$1"; }
pycall() { # outil code-python arguments…
	local tool=$1 code=$2
	shift 2
	(cd "$TMP" && python3 -I -c 'import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("conv", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
args = sys.argv[2:]
'"$code" "$tool" "$@")
}

# --- 1. Manifestes et images -------------------------------------------------------------------
MODS=(openant)
for m in "${MODS[@]}"; do
	dir="$ROOT/modules/$m"
	if python3 "$MODCHECK" manifest "$dir/module.yaml" > "$TMP/mc.log" 2>&1; then ok "$m : manifeste valide"
	else ko "$m : manifeste refusé"; sed 's/^/     /' "$TMP/mc.log"; fi
	if python3 "$MODCHECK" containerfile "$dir/image/Containerfile" "$m" > "$TMP/cf.log" 2>&1; then ok "$m : Containerfile conforme"
	else ko "$m : Containerfile refusé"; sed 's/^/     /' "$TMP/cf.log"; fi
	yq "$dir/module.yaml" > "$TMP/$m.json"
	tool=$(jq -r .scan.tool "$TMP/$m.json")
	expect "$m : outil de l'appliance présent" "$([[ -d "$TOOLS/$tool" ]] && echo oui)" oui
	expect "$m : relais IA seulement" "$(jq -r .scan.network "$TMP/$m.json")" ai-relay
	expect "$m : lancé selon le contenu (applies_to)" "$(jq -r '(.scan.applies_to.detect // []) + (.scan.applies_to.paths // []) | length > 0' "$TMP/$m.json")" true
	expect "$m : hors du profil rapide (catégorie sast ou dast)" "$(jq -r '[.categories[] | select(. == "secrets" or . == "sca" or . == "lint" or . == "ci")] | length' "$TMP/$m.json")" 0
	img=$(jq -r '.image // ""' "$TMP/$m.json")
	if [[ "$(jq -r '.image_pending // false' "$TMP/$m.json")" == true && -z "$img" ]] || [[ "$img" == *@sha256:* ]]; then
		ok "$m : image en attente ou épinglée par empreinte"
	else ko "$m : image non épinglée ($img)"; fi
	expect "$m : licence Apache-2.0 vérifiée" "$(jq -r .license.spdx "$TMP/$m.json")" Apache-2.0
	if [[ -f "$dir/image/requirements.lock" ]]; then
		n=$(grep -c ' --hash=sha256:' "$dir/image/requirements.lock" || true)
		if [[ "$n" -gt 10 ]]; then ok "$m : dépendances à empreintes ($n)"; else ko "$m : requirements.lock sans empreintes"; fi
	fi
	expect "$m : image non root" "$(grep -cx 'USER 65534:65534' "$dir/image/Containerfile")" 1
	# Aucun autre fournisseur : ni clé, ni adresse publique d'un service de modèles.
	if grep -nE 'api\.(openai|anthropic)\.com|generativelanguage\.googleapis|openrouter\.ai|bedrock-runtime|ANTHROPIC_API_KEY=' \
		"$dir/module.yaml" "$TOOLS/$tool/"*.py > "$TMP/net.log"; then
		ko "$m : autre fournisseur prévu"; sed 's/^/     /' "$TMP/net.log"
	else ok "$m : relais de l'appliance seulement"; fi
done

# --- 2. openant (K12) : conversion ----------------------------------------------------------------
OA="$TOOLS/openant/openant_scan.py"
OAM="$ROOT/modules/openant"
oa_convert() { # répertoire de sortie d'OpenAnt → SARIF sur la sortie standard (conversion seule)
	pycall "$OA" 'r, rules, _, _ = m.convert(args[0], True)
json.dump(m.document(r, rules, {"version": m.VERSION}), sys.stdout, ensure_ascii=False, separators=(",", ":"))' "$1"
}
oa_convert "$OAM/tests/native" > "$TMP/oa.sarif"
expect "openant : sortie enregistrée → SARIF identique" "$(jq -S -c . "$TMP/oa.sarif")" "$(jq -S -c . "$OAM/tests/recorded.sarif")"
if python3 "$MODCHECK" expect "$OAM/module.yaml" "$TMP/oa.sarif" > "$TMP/exp.log"; then ok "openant : attentes du banc d'essai"
else ko "openant : attentes du banc d'essai"; sed 's/^/     /' "$TMP/exp.log"; fi
expect "openant : lignes de l'unité retrouvées" \
	"$(jq -r '[.runs[0].results[] | .ruleId + "@" + (.locations[0].physicalLocation.region.startLine | tostring) + "-" + (.locations[0].physicalLocation.region.endLine | tostring)] | join(" ")' "$TMP/oa.sarif")" \
	"openant/cwe-78@25-29 openant/cwe-89@13-22"
expect "openant : gravité, confiance et seconde passe" \
	"$(jq -r '[.runs[0].results[] | .properties | .severity + "/" + (.confidence | tostring) + "/" + .verification] | join(" ")' "$TMP/oa.sarif")" \
	"critical/10/agreed high/9/agreed"
expect "openant : règles par CWE, étiquetées IA" "$(jq -r '[.runs[0].tool.driver.rules[] | .id + ":" + (.properties.tags | join(","))] | join(" ")' "$TMP/oa.sarif")" \
	"openant/cwe-78:security,ai,CWE-78 openant/cwe-89:security,ai,CWE-89"

# Échéance : unités déjà jugées par l'étape 1 reprises depuis les points de reprise, non relues.
pycall "$OA" 'r, rules, n, _ = m.convert(args[0], False)
print(len(r), n, " ".join(sorted(x["ruleId"] + "/" + x["properties"]["verification"] for x in r)))' "$OAM/tests/native" > "$TMP/ck.out"
expect "openant : échéance, unités jugées reprises" "$(cat "$TMP/ck.out")" "2 3 openant/cwe-78/unverified openant/cwe-89/unverified"

# Entrées hostiles : chemins hors du dépôt, CWE et gravités inattendues, textes à caractères de contrôle.
mkdir -p "$TMP/hostile"
cat > "$TMP/hostile/dataset.json" <<'EOF'
{"units": [
 {"id": "a.go:f", "code": {"primary_origin": {"file_path": "a.go", "start_line": 3, "end_line": 2, "function_name": "f"}}},
 {"id": "x:g", "code": {"primary_origin": {"file_path": "../etc/passwd", "start_line": 1, "function_name": "g"}}},
 {"id": "y:h", "code": {"primary_origin": {"file_path": "/etc/shadow", "start_line": 1, "function_name": "h"}}}]}
EOF
cat > "$TMP/hostile/pipeline_output.json" <<'EOF'
{"findings": [
 {"location": {"file": "a.go", "function": "f"}, "cwe_id": "CWE-22", "cwe_name": "Path\u0007 Traversal", "severity": "SEVERE", "confidence": 7, "description": "d", "stage2_verdict": "disagreed"},
 {"location": {"file": "a.go", "function": "f"}, "cwe_id": "CWE-22", "severity": "low"},
 {"location": {"file": "../etc/passwd", "function": "g"}, "cwe_id": 78},
 {"location": {"file": "/etc/shadow", "function": "h"}, "cwe_id": 78},
 {"location": {"file": "b.go", "function": "k"}, "cwe_id": true, "severity": "low", "confidence": 0.31},
 {"location": {"file": "c.go", "function": "r"}, "cwe_id": 89, "stage2_verdict": "rejected"},
 "pas un objet"]}
EOF
oa_convert "$TMP/hostile" > "$TMP/h.sarif"
expect "openant : chemins hors du dépôt écartés, doublons fusionnés, failles réfutées écartées" "$(jq -r '[.runs[0].results[].locations[0].physicalLocation.artifactLocation.uri] | join(" ")' "$TMP/h.sarif")" "a.go b.go"
expect "openant : CWE en texte lu, CWE invalide ignoré" "$(jq -r '[.runs[0].results[].ruleId] | join(" ")' "$TMP/h.sarif")" "openant/cwe-22 openant/finding"
expect "openant : gravité inconnue → medium, confiance hors bornes ignorée" \
	"$(jq -r '[.runs[0].results[] | .properties.severity + "/" + ((.properties.confidence // 0) | tostring)] | join(" ")' "$TMP/h.sarif")" "medium/0 low/3"
expect "openant : fin de région incohérente omise" "$(jq -c '.runs[0].results[0].locations[0].physicalLocation.region' "$TMP/h.sarif")" '{"startLine":3}'
expect "openant : caractères de contrôle retirés" "$(jq -r '.runs[0].tool.driver.rules[0].name' "$TMP/h.sarif")" "Path Traversal"
mkdir -p "$TMP/empty"
expect "openant : sortie absente → aucun résultat" "$(oa_convert "$TMP/empty" | jq '.runs[0].results | length')" 0

# Arguments et relais.
for bad in "/src /tmp/x.sarif 5" "/src /out/x.json 5" "/src /out/x.sarif 0" "/src /out/x.sarif 401" "/src /out/x.sarif x" "/absent /out/x.sarif 5"; do
	rc=0
	# shellcheck disable=SC2086 # arguments découpés volontairement
	OPENAI_BASE_URL=https://127.0.0.1:8443/v1 SCANORIA_OUT_DIR=/out python3 -I "$OA" $bad > /dev/null 2>&1 || rc=$?
	expect "openant : arguments refusés ($bad)" "$rc" 2
done
mkdir -p "$TMP/src" "$TMP/out"
rc=0; env -u OPENAI_BASE_URL SCANORIA_OUT_DIR="$TMP/out" python3 -I "$OA" "$TMP/src" "$TMP/out/o.sarif" 5 > /dev/null 2>&1 || rc=$?
expect "openant : sans relais, panne d'infrastructure" "$rc" 3

# --- 3. openant : l'enveloppe de bout en bout, paquets de substitution ---------------------------
STUB="$TMP/stub"
mkdir -p "$STUB/site/openai/resources/chat" "$STUB/core/openant" "$STUB/core/utilities/llm/providers"
touch "$STUB/site/openai/resources/__init__.py" "$STUB/core/openant/__init__.py" "$STUB/core/utilities/__init__.py" \
	"$STUB/core/utilities/llm/__init__.py" "$STUB/core/utilities/llm/providers/__init__.py"
cat > "$STUB/site/openai/__init__.py" <<'EOF'
SEEN = {}


class OpenAI:
    def __init__(self, api_key=None, base_url=None, timeout=None, max_retries=None):
        SEEN["client"] = {"timeout": timeout, "max_retries": max_retries, "base_url": base_url}
        from openai.resources.chat import completions
        self.chat = type("C", (), {"completions": completions.Completions()})()
EOF
cat > "$STUB/site/openai/resources/chat/__init__.py" <<'EOF'
EOF
cat > "$STUB/site/openai/resources/chat/completions.py" <<'EOF'
import os, types

CALLS = []


class Completions:
    def create(self, **kw):
        CALLS.append(kw)
        if os.environ.get("STUB_FAIL") == "1":
            raise ConnectionError("relais injoignable")
        content = "<think>{\"x\": 1}</think>\n```json\n{\"finding\": \"vulnerable\"}\n```"
        msg = types.SimpleNamespace(content=content)
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])
EOF
cat > "$STUB/core/utilities/llm/providers/openai.py" <<'EOF'
class OpenAIAdapter:
    def validate(self, model):
        raise RuntimeError("sonde au démarrage")
EOF
cat > "$STUB/core/openant/cli.py" <<'EOF'
import argparse, json, os, shutil, sys, time


def build_parser():
    p = argparse.ArgumentParser()
    p.add_argument("cmd")
    p.add_argument("repo")
    p.add_argument("-o")
    p.add_argument("--level")
    p.add_argument("--workers")
    p.add_argument("--limit")
    p.add_argument("--enhance-mode")
    p.add_argument("--backoff")
    for f in ("--no-report", "--no-context", "--no-enhance", "--verify", "--dynamic-test"):
        p.add_argument(f, action="store_true")
    p.set_defaults(func=run)
    return p


def run(args):
    if os.environ.get("STUB_CRASH") == "1":
        raise ImportError("module absent")
    import openai
    from openai.resources.chat import completions
    from utilities.llm.providers.openai import OpenAIAdapter
    OpenAIAdapter().validate("scanoria")
    cfg_path = os.path.join(os.environ["XDG_CONFIG_HOME"], "openant", "config.json")
    cfg = json.load(open(cfg_path))
    client = openai.OpenAI(api_key="k", base_url=cfg["llm_providers"]["relay"]["base_url"])
    errors = 0
    try:
        res = client.chat.completions.create(model="scanoria", max_tokens=20000, tools=[{"x": 1}], tool_choice="auto", messages=[])
        reply = res.choices[0].message.content
    except ConnectionError:
        errors, reply = 1, None
    shutil.copytree(os.environ["STUB_NATIVE"], args.o)
    rep = {"args": {k: v for k, v in vars(args).items() if k != "func"}, "reply": reply,
           "cfg": cfg, "cfg_mode": oct(os.stat(cfg_path).st_mode & 0o777),
           "env": sorted(k for k in ("ANTHROPIC_API_KEY", "GOOGLE_API_KEY", "AWS_SECRET_ACCESS_KEY", "OPENAI_BASE_URL") if k in os.environ),
           "client": openai.SEEN["client"], "call": {k: v for k, v in completions.CALLS[-1].items() if k != "messages"}}
    json.dump(rep, open(os.environ["STUB_REPORT"], "w"))
    print(json.dumps({"status": "success"}))
    if os.environ.get("STUB_SLEEP"):
        time.sleep(float(os.environ["STUB_SLEEP"]))
    return 1
EOF
# Lanceur : les paquets de substitution passent devant (python3 -I ignorerait PYTHONPATH).
cat > "$TMP/launch.py" <<'EOF'
import runpy, sys
sys.path.insert(0, sys.argv[1])
sys.argv = sys.argv[2:]
runpy.run_path(sys.argv[0], run_name="__main__")
EOF
run_oa() { # sortie variables… : l'enveloppe avec les paquets de substitution
	local out=$1
	shift
	rm -rf "$TMP/out" "$TMP/rep.json" && mkdir -p "$TMP/out" "$TMP/work"
	env -i PATH="$PATH" HOME="$TMP" TMPDIR="$TMP/work" SCANORIA_OUT_DIR="$TMP/out" SCANORIA_OPENANT_CORE="$STUB/core" \
		STUB_NATIVE="$OAM/tests/native" STUB_REPORT="$TMP/rep.json" \
		OPENAI_BASE_URL=https://127.0.0.1:8443/v1 OPENAI_API_KEY=jeton SCANORIA_AI_MODEL=scanoria SCANORIA_AI_TIMEOUT_S=2400 \
		ANTHROPIC_API_KEY=a GOOGLE_API_KEY=g AWS_SECRET_ACCESS_KEY=s "$@" \
		python3 -I "$TMP/launch.py" "$STUB/site" "$OA" "$TMP/src" "$TMP/out/$out" 40 2> "$TMP/oa.err"
}
rc=0; run_oa o.sarif || rc=$?
expect "openant : analyse terminée" "$rc" 0
expect "openant : SARIF écrit" "$(jq -r '.runs[0].results | length' "$TMP/out/o.sarif" 2> /dev/null)" 2
expect "openant : arguments passés à OpenAnt" \
	"$(jq -r '.args | [.cmd, .repo, (.o | startswith($w)), .level, .workers, .no_report, .enhance_mode, .limit, .backoff, .verify] | map(tostring) | join(" ")' --arg w "$TMP/work/" "$TMP/rep.json" | sed "s|$TMP|T|g")" \
	"scan T/src true reachable 1 true single-shot 40 30 true"
expect "openant : jamais de test dynamique" "$(jq -r '.args.dynamic_test' "$TMP/rep.json")" false
expect "openant : un seul fournisseur, le relais, pour toutes les phases" \
	"$(jq -r '[.cfg.llm_providers | keys[]] + [.cfg.llm_providers.relay.type, .cfg.llm_providers.relay.base_url] + ([.cfg.llm_configs.scanoria[] | .provider + "/" + .model] | unique) | join(" ")' "$TMP/rep.json")" \
	"relay openai https://127.0.0.1:8443/v1 relay/scanoria"
expect "openant : configuration privée (0600)" "$(jq -r .cfg_mode "$TMP/rep.json")" 0o600
expect "openant : clés d'autres fournisseurs retirées" "$(jq -r '.env | join(" ")' "$TMP/rep.json")" OPENAI_BASE_URL
expect "openant : délai de l'appliance, une reprise" "$(jq -c '.client | [.timeout, .max_retries]' "$TMP/rep.json")" "[2400,1]"
expect "openant : aucun outil transmis, longueur bornée" "$(jq -c '.call' "$TMP/rep.json")" '{"model":"scanoria","max_tokens":8192}'
expect "openant : réponse nettoyée (<think>, clôture Markdown)" "$(jq -r .reply "$TMP/rep.json")" '{"finding": "vulnerable"}'
expect "openant : propriétés du passage" "$(jq -c '.runs[0].properties["scanoria/openant"] | [.units, .max_units, .llm_calls.ok, .partial]' "$TMP/out/o.sarif")" "[3,40,1,false]"

rc=0; run_oa t.sarif SCANORIA_TESTBED=1 || rc=$?
expect "openant : banc d'essai réduit à l'étape 1" "$(jq -r '[.args.no_context, .args.no_enhance, .args.verify, .args.limit] | map(tostring) | join(" ")' "$TMP/rep.json")" "true true false 6"

rc=0; run_oa d.sarif STUB_SLEEP=5 SCANORIA_OPENANT_DEADLINE_S=1 || rc=$?
expect "openant : échéance, SARIF partiel écrit" "$rc $(jq -c '.runs[0].properties["scanoria/openant"] | [.partial, .stopped]' "$TMP/out/d.sarif")" '0 [true,"deadline"]'
expect "openant : échéance, unités jugées gardées sans seconde passe" "$(jq -r '[.runs[0].results[].properties.verification] | unique | join(" ")' "$TMP/out/d.sarif")" unverified

rc=0; run_oa f.sarif STUB_FAIL=1 || rc=$?
expect "openant : appels au relais tous en échec, panne d'infrastructure" "$rc $([[ -e "$TMP/out/f.sarif" ]] && echo écrit || echo absent)" "3 absent"

rc=0; run_oa c.sarif STUB_CRASH=1 || rc=$?
expect "openant : panne d'OpenAnt avant tout appel nommée, jamais « rien à analyser »" "$rc $(grep -c 'failed before any call to the model (ImportError)' "$TMP/oa.err")" "3 1"

# Image : parties de l'amont qui exécuteraient du code retirées, commit vérifié.
CF="$OAM/image/Containerfile"
for p in core/dynamic_tester.py core/patch.py utilities/dynamic_tester utilities/docker_isolation.py utilities/autopatcher; do
	if grep -q "rm -rf .*$p" "$CF"; then ok "openant : image sans $p"; else ko "openant : $p présent dans l'image"; fi
done
# shellcheck disable=SC2016 # motif littéral
expect "openant : commit amont vérifié" "$(grep -c 'test "$(git rev-parse HEAD)" = "$OPENANT_COMMIT"' "$CF")" 1
expect "openant : npm sans script d'installation" "$(grep -c 'npm ci --omit=dev --ignore-scripts' "$CF")" 1

echo
echo "b60-redteam-ia : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
