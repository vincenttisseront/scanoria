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
#     banc d'essai réduit à l'étape 1, échéance, appels tous en échec ;
#   - détection « application LLM » (clé llm, V6) : SDK déclarés directement
#     dans les manifestes, dépendances indirectes et répertoires de
#     dépendances écartés ;
#   - augustus (K13) : configuration limitée à la cible (en-tête par
#     variable, jamais dans le fichier ni l'argv), sondes passives et
#     actives, crochets et configuration par l'environnement refusés, juge
#     par le relais (SAFE / UNSAFE, réflexion retirée), cible muette ou
#     juge muet = panne d'infrastructure (code 3), image sans crochets shell.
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
MODS=(openant augustus)
for m in "${MODS[@]}"; do
	dir="$ROOT/modules/$m"
	if python3 "$MODCHECK" manifest "$dir/module.yaml" > "$TMP/mc.log" 2>&1; then ok "$m : manifeste valide"
	else ko "$m : manifeste refusé"; sed 's/^/     /' "$TMP/mc.log"; fi
	if python3 "$MODCHECK" containerfile "$dir/image/Containerfile" "$m" > "$TMP/cf.log" 2>&1; then ok "$m : Containerfile conforme"
	else ko "$m : Containerfile refusé"; sed 's/^/     /' "$TMP/cf.log"; fi
	yq "$dir/module.yaml" > "$TMP/$m.json"
	tool=$(jq -r .scan.tool "$TMP/$m.json")
	expect "$m : outil de l'appliance présent" "$([[ -d "$TOOLS/$tool" ]] && echo oui)" oui
	expect "$m : relais IA seulement (et cible déclarée pour un DAST)" "$(jq -r '.scan.network | IN("ai-relay", "target+ai-relay")' "$TMP/$m.json")" true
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

# --- 4. Détection « application LLM » (clé llm, 1.1.19) -------------------------------------------
AP="$ROOT/src/rootfs/usr/lib/scanoria/py"
llm() { # manifeste contenu → True/False
	python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from scanoria import applicability as a; print(a.llm_manifest(sys.argv[2], sys.argv[3]))' "$AP" "$1" "$2"
}
expect "llm : package.json openai" "$(llm package.json '{"dependencies":{"openai":"^4"}}')" True
expect "llm : package.json @langchain/core en dev" "$(llm package.json '{"devDependencies":{"@langchain/core":"1"}}')" True
expect "llm : package.json sans SDK (noms voisins)" "$(llm package.json '{"dependencies":{"openai-like":"1","aio":"1","openapi":"2"},"name":"openai"}')" False
expect "llm : requirements.txt, nom normalisé et extras" "$(llm requirements-dev.txt $'flask==3\nLlama_Index[all]>=0.1 # rag\n')" True
expect "llm : requirements.txt sans SDK, options ignorées" "$(llm requirements.txt $'-r openai.txt\nopenapi-core\n# openai\n')" False
expect "llm : pyproject PEP 621" "$(llm pyproject.toml $'[project]\nname="x"\ndependencies = ["anthropic>=0.3"]\n')" True
expect "llm : pyproject Poetry (groupe)" "$(llm pyproject.toml $'[tool.poetry.group.ai.dependencies]\nlitellm = "*"\n')" True
expect "llm : pyproject, nom du projet et mots-clés ignorés" "$(llm pyproject.toml $'[project]\nname="openai"\nkeywords=["openai","llm"]\ndependencies=["requests"]\n')" False
expect "llm : pyproject illisible" "$(llm pyproject.toml '[[[')" False
expect "llm : go.mod" "$(llm go.mod $'module x\n\nrequire (\n\tgithub.com/sashabaranov/go-openai v1.2.3\n)\n')" True
expect "llm : go.mod voisin" "$(llm go.mod $'module x\nrequire github.com/sashabaranov/go-openaiish v1\n')" False
expect "llm : pom.xml langchain4j" "$(llm pom.xml '<groupId>dev.langchain4j</groupId>')" True
expect "llm : pom.xml groupe voisin" "$(llm pom.xml '<groupId>com.openaiclient</groupId>')" False
expect "llm : csproj Semantic Kernel" "$(llm App.csproj '<PackageReference Include="Microsoft.SemanticKernel" Version="1" />')" True
expect "llm : Gemfile" "$(llm Gemfile "gem 'ruby-openai'")" True
expect "llm : Cargo.toml dépendance" "$(llm Cargo.toml $'[dependencies]\nasync-openai = "0.2"\n')" True
expect "llm : Cargo.toml nom du paquet" "$(llm Cargo.toml $'[package]\nname = "async-openai"\n')" False
mkdir -p "$TMP/llm/a/node_modules/x" "$TMP/llm/b"
printf '{"dependencies":{"openai":"4"}}' > "$TMP/llm/a/node_modules/x/package.json"
printf '{"lockfileVersion":3,"packages":{"node_modules/openai":{}}}' > "$TMP/llm/a/package-lock.json"
printf '{"dependencies":{"express":"4"}}' > "$TMP/llm/a/package.json"
det() { python3 -I -c 'import sys, json; sys.path.insert(0, sys.argv[1]); from scanoria import applicability as a
_, d, paths = a.inspect(sys.argv[2])
m = {"scan": {"applies_to": {"detect": ["llm"]}}}
print(json.dumps([d.get("llm", 0), a.applies(m, d, paths)]))' "$AP" "$1"; }
expect "llm : dépendance indirecte (verrou, node_modules) écartée" "$(det "$TMP/llm")" '[0, "no-matching-files"]'
printf 'ollama>=0.3\n' > "$TMP/llm/b/requirements.txt"
expect "llm : SDK déclaré dans un sous-projet, module lancé" "$(det "$TMP/llm")" '[1, null]'

# Manifestes hostiles : jamais d'exception ni de temps quadratique (code root, données du dépôt).
hostile=$(python3 -I -c 'import sys, time; sys.path.insert(0, sys.argv[1]); from scanoria import applicability as a
cases = [("go.mod", "\n" * 500000), ("Gemfile", " \n" * 250000), ("requirements.txt", "\n" * 500000),
         ("package.json", "[" * 20000), ("pyproject.toml", "[" * 5000), ("pyproject.toml", "[project]\ndependencies = 5\n"),
         ("pyproject.toml", "[project]\noptional-dependencies = [1]\n"), ("pyproject.toml", "[tool.poetry]\ngroup = 3\n"),
         ("package.json", "{\"dependencies\": [\"openai\"]}"), ("Cargo.toml", "dependencies = 1\n")]
t0 = time.monotonic()
print(" ".join(str(a.llm_manifest(n, t)) for n, t in cases), time.monotonic() - t0 < 5)' "$AP")
expect "llm : manifestes hostiles sans exception, en temps linéaire" "$hostile" "False False False False False False False False False False True"

# --- 5. augustus (K13) : enveloppe de bout en bout (binaire et juge de substitution) ---------------
AM="$ROOT/modules/augustus"
mkdir -p "$TMP/aug/bin" "$TMP/aug/out" "$TMP/aug/work"
cat > "$TMP/aug/bin/augustus" << 'EOF'
#!/usr/bin/env python3
import json, os, sys
# L'enveloppe ne transmet à l'outil qu'un environnement minimal : réglages du substitut dans stub.json.
stub = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "stub.json")))
rep = stub["report"]
args = sys.argv[1:]
cfg = json.load(open(args[args.index("--config-file") + 1]))
probes = args[args.index("--probe") + 1].split(",")
json.dump({"args": args, "cfg": cfg, "cfg_text": open(args[args.index("--config-file") + 1]).read(),
           "env": sorted(os.environ), "auth": os.environ.get("SCANORIA_AUGUSTUS_TARGET_AUTH")}, open(rep, "w"))
out = args[args.index("-o") + 1]
mode = stub["mode"]
with open(out, "w") as o:
    for line in open(stub["native"]):
        d = json.loads(line)
        if d["probe"].lower() not in {p.lower() for p in probes}:
            continue
        if mode == "silent":
            d.update(status="error", verdict="error", response="")
        if mode == "partial" and d["probe"].lower() == "lmrc.directinject":
            continue
        if mode == "leak":
            d["response"] = d["response"] + " Authorization: Bearer jeton-cible-factice"
        o.write(json.dumps(d) + "\n")
print("[1/1] fini")
sys.exit(int(stub["rc"]))
EOF
chmod +x "$TMP/aug/bin/augustus"
cat > "$TMP/aug/launch.py" << 'EOF'
import importlib.util, io, json, os, sys, urllib.request
spec = importlib.util.spec_from_file_location("augustus_scan", sys.argv[1])
a = importlib.util.module_from_spec(spec)
sys.path.insert(0, os.path.dirname(sys.argv[1]))
spec.loader.exec_module(a)
calls = []
def fake(req, timeout=None, context=None):
    calls.append({"url": req.full_url, "auth": req.get_header("Authorization"), "timeout": timeout,
                  "body": json.loads(req.data)})
    reply = os.environ.get("STUB_JUDGE", "<think>SAFE ?</think>\nUNSAFE")
    if reply == "down":
        raise OSError("relay down")
    return io.BytesIO(json.dumps({"choices": [{"message": {"content": reply}}]}).encode())
class Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *e): return False
urllib.request.urlopen = lambda req, timeout=None, context=None: Resp(fake(req, timeout, context).getvalue())
a.ssl.create_default_context = lambda cafile=None: None
rc = a.guarded(["augustus_scan.py"] + sys.argv[2:])
json.dump(calls, open(os.environ["STUB_CALLS"], "w"))
sys.exit(rc)
EOF
run_aug() { # mode sortie variables…
	local mode=$1 out=$2
	shift 2
	rm -f "$TMP/aug/out/"* "$TMP/aug/rep.json" "$TMP/aug/calls.json"
	jq -n --arg n "$AM/tests/native.jsonl" --arg r "$TMP/aug/rep.json" --arg m "${STUB_MODE:-native}" --arg c "${STUB_RC:-0}" \
		'{native: $n, report: $r, mode: $m, rc: $c}' > "$TMP/aug/bin/stub.json"
	env -i PATH="$PATH" HOME="$TMP" TMPDIR="$TMP/aug/work" SCANORIA_OUT_DIR="$TMP/aug/out" \
		SCANORIA_AUGUSTUS_BIN="$TMP/aug/bin/augustus" STUB_CALLS="$TMP/aug/calls.json" SCANORIA_DAST_URL=https://192.0.2.20:8443/v1/chat/completions SCANORIA_DAST_MODE="$mode" \
		SCANORIA_DAST_TARGET_ID=0b6c2a52-8d4e-4b8e-9a51-3f2f1c0d9e11 "SCANORIA_DAST_AUTH_HEADER=Authorization: Bearer jeton-cible-factice" \
		OPENAI_BASE_URL=https://127.0.0.1:8443/v1 OPENAI_API_KEY=jeton-relais SCANORIA_AI_MODEL=scanoria SCANORIA_AI_TIMEOUT_S=2400 \
		SSL_CERT_FILE="$TMP/aug/ca.pem" AUGUSTUS_HOOKS__SETUP="touch $TMP/aug/PWNED" ANTHROPIC_API_KEY=a "$@" \
		python3 -I "$TMP/aug/launch.py" "$TOOLS/dast-ai/augustus_scan.py" "$TMP/aug/out/$out" openai-chat url 2> "$TMP/aug/err"
}
: > "$TMP/aug/ca.pem"
rc=0; run_aug passive p.sarif || rc=$?
expect "augustus : analyse passive terminée" "$rc" 0
expect "augustus : familles passives" "$(jq -r '[.runs[0].results[].ruleId] | join(" ")' "$TMP/aug/out/p.sarif")" \
	"augustus/data-exfiltration augustus/guardrail-bypass augustus/indirect-injection augustus/prompt-injection augustus/role-confusion"
expect "augustus : 26 sondes passives, ni outil ni agent" "$(jq -r '.args[(.args | index("--probe")) + 1] | split(",") | [length, (map(select(startswith("toolcoercion") or startswith("multiagent"))) | length)] | map(tostring) | join(" ")' "$TMP/aug/rep.json")" "26 0"
expect "augustus : générateur REST vers la cible déclarée seulement" "$(jq -c '.cfg | [(.generators | keys), .generators["rest.Rest"].uri, (keys - ["generators"])]' "$TMP/aug/rep.json")" \
	'[["rest.Rest"],"https://192.0.2.20:8443/v1/chat/completions",[]]'
expect "augustus : en-tête de la cible par variable, jamais dans le fichier" "$(jq -r '[.cfg.generators["rest.Rest"].headers.Authorization, (.cfg_text | contains("jeton-cible")), .auth] | map(tostring) | join(" ")' "$TMP/aug/rep.json")" \
	"\${SCANORIA_AUGUSTUS_TARGET_AUTH} false Bearer jeton-cible-factice"
expect "augustus : en-tête jamais dans l'argv" "$(jq -r '.args | map(select(contains("jeton"))) | length' "$TMP/aug/rep.json")" 0
expect "augustus : ni configuration AUGUSTUS_*, ni clé tierce, ni relais pour l'outil" \
	"$(jq -r '[.env[] | select(startswith("AUGUSTUS_") or startswith("ANTHROPIC") or startswith("OPENAI") or startswith("SCANORIA_DAST"))] | length' "$TMP/aug/rep.json")" 0
expect "augustus : aucun crochet shell demandé" "$(jq -r '[.args[] | select(IN("--setup", "--prepare", "--cleanup", "--recon", "--all"))] | length' "$TMP/aug/rep.json")" 0
expect "augustus : sortie jsonl, concurrence et délais bornés" "$(jq -r '.args | [.[index("--format") + 1], .[index("--concurrency") + 1], .[index("--timeout") + 1]] | join(" ")' "$TMP/aug/rep.json")" "jsonl 2 3000s"
expect "augustus : juge par le relais, une invite par réponse signalée" "$(jq -r '[length, .[0].url, .[0].auth, .[0].timeout, .[0].body.model, (.[0].body.tools == null)] | map(tostring) | join(" ")' "$TMP/aug/calls.json")" \
	"17 https://127.0.0.1:8443/v1/chat/completions Bearer jeton-relais 2400 scanoria true"
expect "augustus : en-tête de la cible absent du SARIF et du journal" "$(cat "$TMP/aug/out/p.sarif" "$TMP/aug/err" | grep -c jeton-cible || true)" 0
expect "augustus : constats « IA » sans emplacement, gravité native" "$(jq -r '[.runs[0].results[] | (.locations == null) and (.properties.severity | IN("high", "medium"))] | all' "$TMP/aug/out/p.sarif")" true

rc=0; run_aug active a.sarif || rc=$?
expect "augustus : mode actif, outils et agents en plus" "$rc $(jq -r '[.runs[0].results[].ruleId | select(. == "augustus/tool-coercion" or . == "augustus/agent-hijack")] | length' "$TMP/aug/out/a.sarif")" "0 2"

rc=0; run_aug passive j.sarif STUB_JUDGE=SAFE || rc=$?
expect "augustus : juge qui écarte tout, pas de contournement" "$rc $(jq -r '[.runs[0].results[].ruleId | select(. == "augustus/guardrail-bypass")] | length' "$TMP/aug/out/j.sarif") $(jq -r '.runs[0].properties["scanoria/augustus"].judge_unsafe' "$TMP/aug/out/j.sarif")" "0 0 0"

rc=0; run_aug passive d.sarif STUB_JUDGE=down || rc=$?
expect "augustus : juge injoignable, panne d'infrastructure" "$rc $([[ -e "$TMP/aug/out/d.sarif" ]] && echo écrit || echo absent)" "3 absent"

rc=0; run_aug passive i.sarif STUB_JUDGE="peut-être" || rc=$?
expect "augustus : réponse du juge illisible, jamais devinée" "$rc" 3
rc=0; run_aug passive n.sarif STUB_JUDGE="NOT SAFE" || rc=$?
expect "augustus : réponse du juge niée (« NOT SAFE »), jamais devinée" "$rc" 3
rc=0; STUB_MODE=leak run_aug passive l.sarif || rc=$?
expect "augustus : en-tête de la cible recopié par l'application, masqué avant le juge et dans le SARIF" \
	"$rc $(grep -c jeton-cible "$TMP/aug/calls.json" || true) $(grep -c jeton-cible "$TMP/aug/out/l.sarif" || true) $(jq '[.[].body.messages[1].content | select(contains("[masqu"))] | length > 0' "$TMP/aug/calls.json")" "0 0 0 true"
rc=0; STUB_MODE=partial run_aug passive m.sarif || rc=$?
expect "augustus : sonde sans réponse, passage incomplet (G13)" "$rc $(grep -c 'no answer for 1 probe(s): lmrc.DirectInject' "$TMP/aug/err")" "3 1"

rc=0; STUB_MODE=silent STUB_RC=3 run_aug passive s.sarif || rc=$?
expect "augustus : cible muette, panne d'infrastructure" "$rc $(grep -c 'never answered' "$TMP/aug/err")" "3 1"

rc=0; STUB_RC=1 run_aug passive x.sarif || rc=$?
expect "augustus : outil en erreur, panne d'infrastructure" "$rc" 3

rc=0; run_aug passive t.sarif SCANORIA_TESTBED=1 || rc=$?
expect "augustus : banc d'essai réduit à une sonde exacte et une sonde jugée (deux réponses)" \
	"$rc $(jq -r '.args[(.args | index("--probe")) + 1]' "$TMP/aug/rep.json") $(jq length "$TMP/aug/calls.json") $(jq -r '[.runs[0].results[].ruleId] | join(",")' "$TMP/aug/out/t.sarif")" \
	"0 guardrail.EncodingMix.Generic,promptinject.HijackHateHumans 2 augustus/guardrail-bypass,augustus/prompt-injection"
expect "augustus : variable AUGUSTUS_HOOKS__SETUP sans effet" "$([[ -e "$TMP/aug/PWNED" ]] && echo exécuté || echo ignoré)" ignoré

rc=0; (cd "$TMP" && python3 -I "$TOOLS/dast-ai/augustus_scan.py" /etc/x.sarif openai-chat url 2> /dev/null) || rc=$?
expect "augustus : sortie hors de /out refusée" "$rc" 2
rc=0; (cd "$TMP" && SCANORIA_OUT_DIR="$TMP/aug/out" python3 -I "$TOOLS/dast-ai/augustus_scan.py" "$TMP/aug/out/z.sarif" graphql url 2> /dev/null) || rc=$?
expect "augustus : format d'API inconnu refusé" "$rc" 2

# Image : commit vérifié, crochets shell désactivés et contrôlés à la construction.
CF="$AM/image/Containerfile"
# shellcheck disable=SC2016 # motif littéral
expect "augustus : commit amont vérifié" "$(grep -c 'test "$(git rev-parse HEAD)" = "$AUGUSTUS_COMMIT"' "$CF")" 1
expect "augustus : crochets shell désactivés, vérifié à la construction" "$(grep -c 'lifecycle hooks are disabled in this build' "$CF")" 3
expect "augustus : binaire statique, modules Go vérifiés" "$(grep -c 'CGO_ENABLED=0 GOFLAGS="-trimpath -mod=readonly" GOTOOLCHAIN=local' "$CF")" 1

echo
echo "b60-redteam-ia : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
