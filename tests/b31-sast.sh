#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b31-sast — modules SAST, IaC et CI et jeux de règles G4 (0.7, chantier A),
# sans root ni conteneur. Cas :
#   - manifestes valides (schéma), réseau « none », image épinglée par
#     empreinte ou construite (image/Containerfile : FROM @sha256, USER 65534,
#     binaire vérifié par sha256sum, dépendances Python par empreinte) ;
#   - règles maison Opengrep (AGPL) : identifiants « scanoria- », métadonnées ;
#   - enveloppe sast_run.py : SARIF reproduit à l'identique (Bandit, Scorecard),
#     chemins hors de /src écartés, extraits et messages des règles de secrets
#     masqués, règles invalides → code 3, aucune règle → code 4, moteur appelé
#     depuis un répertoire de travail (identifiants non préfixés), politiques
#     Checkov découpées, seuil Scorecard ;
#   - jeux de règles côté runner (rulesets.py) : références hostiles (slug,
#     moteur, empreinte, lien, propriétaire, taille), [extend] gitleaks, KICS
#     dépliés, un seul jeu pour gitleaks, Semgrep sans jeu → « skipped » ;
#   - demande validate-ruleset : schéma (hostiles), module absent, contenu
#     absent ou altéré, règles refusées par le moteur, exemples comptés, et
#     montages (/src, /out, /rules en lecture seule, réseau none) ;
#   - registres : type et codes déclarés partout (helper, console, schémas).
# Dépendances : bash, python3 (≥ 3.10), python3-yaml, python3-jsonschema, jq.

# shellcheck disable=SC2015,SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
SAST="$ROOT/src/rootfs/usr/lib/scanoria/scan-tools/sast"
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for t in python3 jq sha256sum; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}
MODS=(opengrep semgrep checkov kics bandit zizmor poutine scorecard shellcheck hadolint actionlint)

# --- 1. Manifestes et images ------------------------------------------------------------------
for id in "${MODS[@]}" gitleaks; do
	if python3 "$ROOT/tests/lib/modcheck.py" manifest "$ROOT/modules/$id/module.yaml" > "$TMP/mc.log" 2>&1; then ok "$id : manifeste valide (schéma)"
	else ko "$id : manifeste refusé"; sed 's/^/     /' "$TMP/mc.log"; fi
done
python3 -I - "$ROOT" "${MODS[@]}" > "$TMP/man.txt" <<-'EOF'
	import os, re, sys, yaml
	root = sys.argv[1]
	for mid in sys.argv[2:]:
	    m = yaml.safe_load(open(os.path.join(root, "modules", mid, "module.yaml"), encoding="utf-8"))
	    scan = m["scan"]
	    pending = m.get("image_pending") is True
	    img = m.get("image") or ""
	    good_img = (pending and not img) or bool(re.search(r"@sha256:[0-9a-f]{64}$", img))
	    cf = os.path.join(root, "modules", mid, "image", "Containerfile")
	    print(mid, scan.get("network"), "img-ok" if good_img else "img-KO", "built" if pending else "upstream",
	          "cf" if os.path.isfile(cf) else "nocf", "testbed" if os.path.isdir(os.path.join(root, "modules", mid, "testbed")) else "notestbed")
	EOF
while read -r id net img kind cf tb; do
	expect "$id : réseau none, image épinglée, banc d'essai" "$net $img $tb" "none img-ok testbed"
	if [[ "$kind" == built ]]; then expect "$id : image construite depuis image/Containerfile" "$cf" cf; fi
done < "$TMP/man.txt"
for cf in "$ROOT"/modules/{opengrep,zizmor,poutine,scorecard,shellcheck,hadolint,actionlint}/image/Containerfile; do
	id=$(basename "$(dirname "$(dirname "$cf")")")
	froms=$(grep -cE '^FROM ' "$cf"); pinned=$(grep -cE '^FROM [^ ]+@sha256:[0-9a-f]{64}( AS [a-z]+)?$' "$cf")
	expect "$id : chaque FROM épinglé par empreinte" "$pinned" "$froms"
	expect "$id : utilisateur final 65534" "$(grep -E '^USER ' "$cf" | tail -1)" "USER 65534:65534"
	grep -q 'ARG SOURCE_DATE_EPOCH' "$cf" && ok "$id : SOURCE_DATE_EPOCH" || ko "$id : SOURCE_DATE_EPOCH absent"
	grep -q 'org.opencontainers.image.licenses' "$cf" && ok "$id : étiquettes OCI" || ko "$id : étiquettes OCI absentes"
done
# Lint (1.0.5) : binaire statique copié d'une image officielle épinglée par empreinte (étape nommée).
for id in shellcheck hadolint actionlint; do
	cf="$ROOT/modules/$id/image/Containerfile"
	grep -qE "^COPY --from=upstream /[a-z/]+/$id /usr/local/bin/$id\$" "$cf" && grep -qE '^FROM docker\.io/[a-z0-9/-]+@sha256:[0-9a-f]{64} AS upstream$' "$cf" \
		&& ok "$id : binaire amont copié d'une image épinglée" || ko "$id : binaire amont non épinglé"
done
grep -q 'sha256sum -c' "$ROOT/modules/opengrep/image/Containerfile" && ok "opengrep : binaire vérifié par sha256sum" || ko "opengrep : binaire non vérifié"
grep -q 'cosign verify-blob' "$ROOT/modules/opengrep/image/verify.sh" && ok "opengrep : signature cosign vérifiée avant construction" || ko "opengrep : verify.sh sans cosign"
grep -qE '^ +--hash=sha256:[0-9a-f]{64}$' "$ROOT/modules/zizmor/image/requirements.lock" && grep -q -- '--require-hashes' "$ROOT/modules/zizmor/image/Containerfile" \
	&& ok "zizmor : dépendance Python installée par empreinte" || ko "zizmor : requirements.lock sans empreinte"

# --- 2. Règles maison Opengrep ----------------------------------------------------------------
R=$(python3 -I - "$SAST/rules/opengrep/scanoria-base.yaml" <<-'EOF'
	import sys, yaml
	rules = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))["rules"]
	bad = [r.get("id") for r in rules if not str(r.get("id", "")).startswith("scanoria-")
	       or not (r.get("metadata") or {}).get("cwe") or r.get("severity") not in ("ERROR", "WARNING", "INFO")]
	print(len(rules), len({r["id"] for r in rules}), len(bad))
	EOF
)
read -r n uniq bad <<< "$R"
expect "règles maison : identifiants uniques" "$uniq" "$n"
expect "règles maison : préfixe scanoria-, CWE et gravité" "$bad" 0
head -3 "$SAST/rules/opengrep/scanoria-base.yaml" | grep -q 'AGPL-3.0-or-later' && ok "règles maison : en-tête SPDX AGPL" || ko "règles maison : en-tête SPDX absent"
# 1.1.13, 1.2.1, 1.6.1 : cas annotés (« ruleid », « ok », « flow »), forme et teinte, entre
# fonctions et entre fichiers, par l'enveloppe et le vrai moteur (banc -live sans lui).
if command -v opengrep > /dev/null; then
	mkdir -p "$TMP/og/src" "$TMP/og/out" "$TMP/og/rules"
	cp -R "$ROOT/tests/fixtures/opengrep/." "$TMP/og/src/"
	python3 -I - "$SAST/sast_run.py" "$TMP/og" "$SAST/rules/opengrep/scanoria-base.yaml" <<-'EOF' > "$TMP/og.log" 2>&1 || true
		import importlib.util, sys
		spec = importlib.util.spec_from_file_location("sast_run", sys.argv[1])
		s = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(s)
		t = sys.argv[2]
		s.SRC, s.OUT, s.RULES, s.GREP_WORK = t + "/src", t + "/out", t + "/rules", t + "/work"
		s.BUILTIN_OPENGREP = sys.argv[3]
		s.run_grep("opengrep", [])
	EOF
	if R=$(python3 -I "$ROOT/tests/lib/opengrep_cases.py" "$TMP/og/out/opengrep.sarif" "$TMP/og/src" 2>&1); then ok "règles maison : cas annotés vérifiés par opengrep ($R)"
	else ko "règles maison : cas annotés en échec ($(head -5 <<< "$R" | tr '\n' ' '))"; fi
else
	echo "-- règles maison : cas annotés non vérifiés (opengrep non installé)"
fi

# --- 3. Enveloppe sast_run.py -----------------------------------------------------------------
for spec in "bandit:" "scorecard:--min-score=4" "shellcheck:" "hadolint:" "actionlint:"; do
	id=${spec%%:*}; opt=${spec#*:}
	# shellcheck disable=SC2086
	python3 -I "$ROOT/tests/lib/sast_convert.py" "$id" "$ROOT/modules/$id/tests/native.json" "$TMP/$id.sarif" $opt
	if cmp -s "$TMP/$id.sarif" "$ROOT/modules/$id/tests/converted.sarif"; then ok "$id : conversion identique à tests/converted.sarif"
	else ko "$id : conversion différente de tests/converted.sarif (relancer tests/lib/sast_convert.py)"; fi
done
grep -q 'valeur-de-test' "$ROOT/modules/bandit/tests/converted.sarif" && ko "bandit : valeur d'un mot de passe recopiée" || ok "bandit : valeur d'un mot de passe jamais recopiée (extrait ni message)"

# Fonctions de l'enveloppe, chemins /src, /out, /rules redirigés vers des dossiers de test.
cat > "$TMP/st.py" <<-'EOF'
	import importlib.util, json, os, sys
	spec = importlib.util.spec_from_file_location("sast_run", sys.argv[1])
	s = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(s)
	t = sys.argv[2]
	s.SRC, s.OUT, s.RULES = t + "/src", t + "/out", t + "/rules"
	s.GREP_WORK, s.CHECKOV_WORK = t + "/work", t + "/ckwork"
	for d in ("src", "out", "rules"):
	    os.makedirs(os.path.join(t, d), exist_ok=True)
	def rc(fn, *a):
	    try:
	        fn(*a)
	        return 0
	    except s.ToolError as e:
	        return e.code
	exec(sys.argv[3])
	EOF
st() { rm -rf "$TMP/w"; mkdir -p "$TMP/w"; python3 -I "$TMP/st.py" "$SAST/sast_run.py" "$TMP/w" "$@"; }

R=$(st '
doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x", "rules": [
  {"id": "generic.secrets.api-key", "shortDescription": {"text": "API key in code"}},
  {"id": "python.eval", "properties": {"tags": ["CWE-95"]}},
  {"id": "custom.cred", "properties": {"tags": ["CWE-798: Use of Hard-coded Credentials"]}}]}},
  "originalUriBaseIds": {"SRC": {"uri": "file:///src/"}},
  "results": [
  {"ruleId": "generic.secrets.api-key", "message": {"text": "found key AKIA-valeur-piege"},
   "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file://" + s.SRC + "/app/conf.py", "uriBaseId": "SRC"}, "region": {"startLine": 3, "snippet": {"text": "KEY=valeur-piege"}}}}],
   "fixes": [{"description": {"text": "remove valeur-piege"}}]},
  {"ruleId": "python.eval", "message": {"text": "eval"},
   "locations": [{"physicalLocation": {"artifactLocation": {"uri": s.SRC + "/./app/x.py"}, "region": {"startLine": 1, "snippet": {"text": "a" * 5000}}}}]},
  {"ruleId": "custom.cred", "message": {"text": "password valeur-piege"},
   "locations": [{"physicalLocation": {"artifactLocation": {"uri": "../../etc/passwd"}, "region": {"startLine": 1, "snippet": {"text": "valeur-piege"}}}}]}]}]}
out = s.tidy_sarif(doc, "x")
r = out["runs"][0]["results"]
print(json.dumps([
  r[0]["locations"][0]["physicalLocation"]["artifactLocation"],
  r[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
  len(r[1]["locations"][0]["physicalLocation"]["region"]["snippet"]["text"]),
  "uri" in r[2]["locations"][0]["physicalLocation"]["artifactLocation"],
  "valeur-piege" in json.dumps(out), "fixes" in r[0], r[0]["message"]["text"], r[2]["message"]["text"],
  "originalUriBaseIds" in out["runs"][0], out["runs"][0]["properties"]["scanoria"]["wrapper"]]))
')
# 1.6.1 (Q1) : chemin de la donnée borné et relatif, fusion d'une règle de teinte et d'une règle de forme.
RFL=$(st '
def at(uri, n, label):
    return {"location": {"message": {"text": label}, "physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": n, "snippet": {"text": "x" * 900}}}}}
def res(rid, n, flow=None):
    r = {"ruleId": rid, "message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": s.SRC + "/b.py"}, "region": {"startLine": n, "endLine": n}}}]}
    if flow:
        r["codeFlows"] = [{"threadFlows": [{"locations": flow}]}]
    return r
a, b = s.SRC + "/a.py", s.SRC + "/b.py"
long = [at(a, 1, "Source: x")] + [at(a, n, "Propagator : y") for n in range(2, 90)] + [at(b, 9, "Sink: z")]
doc = {"runs": [{"tool": {"driver": {"name": "o", "rules": [
  {"id": "faible", "defaultConfiguration": {"level": "note"}, "properties": {"tags": ["CWE-601"]}}, {"id": "redir", "properties": {"tags": ["CWE-601"]}},
  {"id": "forme", "properties": {"tags": ["CWE-22: Path"]}}, {"id": "teinte", "properties": {"tags": ["CWE-22: Autre libelle"]}}, {"id": "autre", "properties": {"tags": ["CWE-89"]}}]}},
  "results": [res("forme", 9), res("teinte", 9, long), res("autre", 9, [at(a, 1, "Source: x"), at("../../etc/passwd", 1, "Sink: z")]), res("teinte", 20, [at(a, 1, "Source: x"), at(b, 20, "Sink: z")]),
    res("faible", 30), res("redir", 30, [at(a, 1, "Source: x"), at(b, 30, "Sink: z")])]}]}
s.join_flows(doc)
rs = s.tidy_sarif(doc, "opengrep")["runs"][0]["results"]
f = rs[0]["codeFlows"][0]["threadFlows"][0]["locations"]
print(json.dumps([[r["ruleId"] for r in rs], rs[0]["properties"]["scanoria/flow-rule"], len(f), f[0]["kinds"], f[1]["kinds"], f[-1]["kinds"],
  f[-1]["location"]["physicalLocation"]["artifactLocation"]["uri"], len(f[0]["location"]["physicalLocation"]["region"]["snippet"]["text"]), "codeFlows" in rs[1], len(rs[2]["codeFlows"])]))
')
expect "chemin de la donnée : fusion (jamais dans un résultat moins grave), bornes, étape hors de /src retirée" "$RFL" '[["forme", "autre", "teinte", "faible", "redir"], "teinte", 40, ["source"], ["step"], ["sink"], "b.py", 200, false, 1]'
RCK=$(st '
s.SRC = "/src"
doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Checkov"}}, "results": [
  {"ruleId": "CKV_DOCKER_2", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/modules/x/Dockerfile"}}}]},
  {"ruleId": "CKV_DOCKER_3", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/src/app.tf"}}}]},
  {"ruleId": "CKV_DOCKER_7", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/src/infra/main.tf"}}}]}]}]}
r = s.tidy_sarif(s.checkov_rooted_uris(doc), "checkov")["runs"][0]["results"]
print(json.dumps([x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for x in r]))
')
expect "checkov : chemin « src/… » de Checkov remis relatif à /src (1.4.7)" "$RCK" '["modules/x/Dockerfile", "src/app.tf", "infra/main.tf"]'
expect "SARIF : chemin relatif à /src, uriBaseId retiré" "$(jq -c '.[0]' <<< "$R")" '{"uri":"app/conf.py"}'
expect "SARIF : chemin « /src/./ » normalisé" "$(jq -r '.[1]' <<< "$R")" app/x.py
expect "SARIF : extrait borné à 400 caractères" "$(jq -r '.[2]' <<< "$R")" 400
expect "SARIF : chemin « .. » écarté" "$(jq -r '.[3]' <<< "$R")" false
expect "SARIF : valeur d'un secret jamais recopiée (extrait, message, correction)" "$(jq -r '.[4]' <<< "$R") $(jq -r '.[5]' <<< "$R")" "false false"
expect "SARIF : message d'une règle de secret remplacé par sa description" "$(jq -r '.[6]' <<< "$R")" "API key in code"
expect "SARIF : CWE-798 reconnu comme règle de secret" "$(jq -r '.[7]' <<< "$R")" "Possible hardcoded secret (custom.cred)"
expect "SARIF : propriétés de l'enveloppe" "$(jq -r '.[8]' <<< "$R") $(jq -r '.[9]' <<< "$R")" "false sast_run"

# Faux moteur : journalise ses arguments et son répertoire, écrit une sortie selon le cas.
cat > "$TMP/fakegrep" <<-'EOF'
	#!/usr/bin/env python3
	import json, os, sys
	a = sys.argv[1:]
	inter = "--enable-interfile" in a
	log = os.environ["FAKE_LOG"] + (".inter" if inter else "")
	json.dump({"argv": a, "cwd": os.getcwd(), "files": sorted(os.listdir("."))}, open(log, "w"))
	print("SORTIE-TEXTE")
	mode = os.environ.get("FAKE_INTER", "ok") if inter else os.environ.get("FAKE_MODE", "ok")
	late = mode == "late" or (mode == "late1" and a[a.index("--interfile-depth") + 1] != "1")
	if mode == "deep":
	    mode = "ok" if a[a.index("--interfile-depth") + 1] == "1" else "2"
	if mode not in ("ok", "late", "late1"):
	    sys.exit(int(mode))
	out = a[a.index("--sarif-output") + 1]
	notes = [{"message": {"text": "Timeout when running work.scanoria-lente: 15s"}}] if inter and late else []
	json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "fake", "rules": [{"id": "interne-eval"}]}},
	           "invocations": [{"toolExecutionNotifications": notes}],
	           "results": [{"ruleId": "interne-eval", "message": {"text": "eval"}, "locations": [{"physicalLocation":
	           {"artifactLocation": {"uri": a[-1] + "/app.py"}, "region": {"startLine": 1}}}]}]}]}, open(out, "w"))
	sys.exit(1)
	EOF
chmod 0755 "$TMP/fakegrep"
export SCANORIA_OPENGREP_BIN="$TMP/fakegrep" SCANORIA_SEMGREP_BIN="$TMP/fakegrep" FAKE_LOG="$TMP/fake.json"
GREP_SETUP='
os.makedirs(s.RULES + "/interne"); open(s.RULES + "/interne/rules.yaml", "w").write("rules: []\n")
os.makedirs(s.RULES + "/Mauvais"); open(s.RULES + "/Mauvais/rules.yaml", "w").write("rules: []\n")
os.symlink("/etc", s.RULES + "/lien")
'
R=$(st "$GREP_SETUP"'
print(rc(s.run_grep, "opengrep", []), json.load(open(s.OUT + "/opengrep.sarif"))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])')
expect "opengrep : résultats (code 1) acceptés, chemin relatif" "$R" "0 app.py"
expect "opengrep : jeux montés et règles maison, depuis le répertoire de travail" \
	"$(jq -c '[.files, .cwd == ($w + "/work"), (.argv | index("--config") != null), (.argv | index("--metrics") == null), .argv[-1] == ($w + "/src")]' --arg w "$TMP/w" "$TMP/fake.json")" \
	'[["interne.yaml","scanoria-base.yaml"],true,true,true,true]'
R=$(st "$GREP_SETUP"'print(rc(s.run_grep, "opengrep", ["--builtin=false"]))')
expect "opengrep : option builtin_rules=false, règles maison retirées" "$R $(jq -c .files "$TMP/fake.json")" '0 ["interne.yaml"]'
R=$(st 'print(rc(s.run_grep, "opengrep", ["--builtin=false"]))')
expect "opengrep : aucune règle → code 4" "$R" 4
R=$(st "$GREP_SETUP"'print(rc(s.run_grep, "semgrep", []))')
expect "semgrep : jeux montés seulement, métriques coupées, règles OSS" "$R $(jq -c '[.files, (.argv | index("--metrics") != null), (.argv | index("--oss-only") != null)]' "$TMP/fake.json")" \
	'0 [["interne.yaml"],true,true]'
R=$(st 'print(rc(s.run_grep, "semgrep", []))')
expect "semgrep sans jeu (banc d'essai) : règles maison à défaut" "$R $(jq -c .files "$TMP/fake.json")" '0 ["scanoria-base.yaml"]'
# 1.6.1 (Q1) : passe entre fichiers seulement si une règle le demande, jamais fatale, état noté.
expect "opengrep : seconde passe pour les règles maison" "$(jq -c '[(.argv | index("--interfile-depth") != null), (.argv[-1] == ($w + "/src"))]' --arg w "$TMP/w" "$TMP/fake.json.inter")" "[true,true]"
rm -f "$TMP/fake.json.inter"
R=$(st "$GREP_SETUP"'print(rc(s.run_grep, "opengrep", ["--builtin=false"]))')
expect "opengrep : jeu sans « interfile », une seule passe" "$R $([[ -e "$TMP/fake.json.inter" ]] && echo oui || echo non)" "0 non"
INTER='
r = rc(s.run_grep, "opengrep", [])
run_ = json.load(open(s.OUT + "/opengrep.sarif"))["runs"][0]
p = run_["properties"]["scanoria"]
print(json.dumps([r, len(run_["results"]), p.get("interfile"), p.get("interfile_late_rules"), sorted(os.listdir(s.OUT))]))'
for spec in 'ok|[0, 1, "complete", null, ["opengrep.sarif"]]' '2|[0, 1, "failed", null, ["opengrep.sarif"]]' \
	'late1|[0, 1, "partial", ["scanoria-lente"], ["opengrep.sarif"]]' 'late|[0, 1, "partial", ["scanoria-lente"], ["opengrep.sarif"]]'; do
	expect "opengrep : passe entre fichiers « ${spec%%|*} », résultats principaux gardés" "$(FAKE_INTER=${spec%%|*} st "$INTER")" "${spec#*|}"
done
expect "opengrep : budget du module épuisé, passe entre fichiers non lancée et dite" "$(rm -f "$TMP/fake.json.inter"; st "s.MODULE_BUDGET = 0$INTER")$([[ -e "$TMP/fake.json.inter" ]] && echo oui)" '[0, 1, "failed", null, ["opengrep.sarif"]]'
expect "opengrep : première passe en échec, seconde moins profonde gardée" "$(FAKE_INTER=deep st "$INTER")" '[0, 1, "partial", null, ["opengrep.sarif"]]'
expect "opengrep : sortie texte du moteur (lignes de code) hors du journal" "$(st "$INTER" 2>&1 | grep -c SORTIE-TEXTE)" 0
for code in 2 7; do
	R=$(FAKE_MODE=$code st "$GREP_SETUP"'print(rc(s.run_grep, "opengrep", []))')
	expect "opengrep : sortie $code avec un jeu de règles → règles invalides (code 3)" "$R" 3
done
R=$(FAKE_MODE=2 st 'print(rc(s.run_grep, "opengrep", []))')
expect "opengrep : sortie 2 sur les seules règles maison → échec de l'outil (code 2)" "$R" 2
R=$(SCANORIA_OPENGREP_BIN=/nonexistent st "$GREP_SETUP"'print(rc(s.run_grep, "opengrep", []))')
expect "opengrep : binaire absent → échec de l'outil (code 2)" "$R" 2

if python3 -c 'import yaml' 2> /dev/null; then
	R=$(st '
os.makedirs(s.RULES + "/pol")
open(s.RULES + "/pol/policies.yaml", "w").write("- metadata: {id: CKV2_INT_1, name: a}\n  definition: {cond_type: attribute, resource_types: [aws_s3_bucket], attribute: acl, operator: not_equals, value: public-read}\n- metadata: {id: CKV2_INT_2, name: b}\n  definition: {or: [{cond_type: attribute, resource_types: [aws_s3_bucket], attribute: versioning, operator: exists}]}\n")
dirs, ids = s.checkov_external_dirs(s.CHECKOV_WORK)
print(json.dumps([ids, sorted(os.listdir(dirs[0]))]))')
	expect "checkov : politiques découpées une par fichier" "$R" '[["CKV2_INT_1", "CKV2_INT_2"], ["policy-000.yaml", "policy-001.yaml"]]'
	for bad in '"!!python/object/apply:os.system [id]"' '"- metadata: {name: sans-id}\n  definition: {}"' '"a: [1"' '"- 42"' '"- metadata: {id: CKV2_INT_3}\n  definition: {cond_type: nimporte, operator: x}"' '"- metadata: {id: CKV2_INT_4}\n  definition: {and: []}"'; do
		R=$(st "
os.makedirs(s.RULES + '/pol'); open(s.RULES + '/pol/policies.yaml', 'w').write($bad)
print(rc(s.checkov_external_dirs, s.CHECKOV_WORK))")
		expect "checkov : politique hostile ou invalide → règles invalides (code 3) : $bad" "$R" 3
	done
fi

R=$(st '
rep = json.load(open(sys.argv[4]))
for v in ("4", "3.2", "0"):
    d = s.convert_scorecard(rep, float(v))
    print(v, d["runs"][0]["results"][0]["ruleId"])
print(rc(s.parse_min_score, ["--min-score=11"]), rc(s.parse_min_score, ["--min-score=abc"]), s.parse_min_score([]))
print(rc(s.convert_scorecard, {"checks": "x"}, 4.0), rc(s.convert_bandit, {"results": None}))' "$ROOT/modules/scorecard/tests/native.json")
expect "scorecard : seuil 4, score 3.2 → résultat de seuil en tête" "$(sed -n 1p <<< "$R")" "4 scorecard/score-below-threshold"
expect "scorecard : seuil égal au score → pas de résultat de seuil" "$(sed -n 2p <<< "$R")" "3.2 scorecard/Token-Permissions"
expect "scorecard : seuil hors bornes refusé, défaut 4" "$(sed -n 4p <<< "$R")" "2 2 4.0"
expect "rapports natifs malformés refusés (code 2)" "$(sed -n 5p <<< "$R")" "2 2"

# 1.1.10 : code 1 de scorecard (contrôle en erreur interne) avec rapport écrit → rapport gardé.
cat > "$TMP/fake-scorecard" <<-EOF
	#!/bin/sh
	out=""; while [ \$# -gt 0 ]; do [ "\$1" = --output ] && out=\$2; shift; done
	cp "$ROOT/modules/scorecard/tests/native.json" "\$out"; exit "\${FAKE_RC:-1}"
	EOF
chmod +x "$TMP/fake-scorecard"
R=$(SCANORIA_SCORECARD_BIN="$TMP/fake-scorecard" st '
print(rc(s.run_scorecard, ["--min-score=4"]), os.path.isfile(s.OUT + "/scorecard.sarif"))' 2>/dev/null)
expect "scorecard : code 1 avec rapport écrit → rapport converti" "$R" "0 True"
R=$(FAKE_RC=2 SCANORIA_SCORECARD_BIN="$TMP/fake-scorecard" st '
print(rc(s.run_scorecard, ["--min-score=4"]))' 2>/dev/null)
expect "scorecard : autre code → erreur de l'outil (code 2)" "$R" 2

# 1.4.20 : zizmor sans fichier à auditer (sortie 3), workflows Forgejo et Gitea nommés un par un.
cat > "$TMP/fakezizmor" <<-'EOF'
	#!/usr/bin/env python3
	import json, os, sys
	if "--version" in sys.argv:
	    print("zizmor 0.0.1"); sys.exit(0)
	json.dump(sys.argv[1:], open(os.environ["FAKE_LOG"], "w"))
	if os.environ.get("FAKE_MODE", "ok") != "ok":
	    sys.exit(int(os.environ["FAKE_MODE"]))
	json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "zizmor", "rules": []}}, "results": [
	  {"ruleId": "zizmor/x", "message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": sys.argv[-1]}}}]}]}]}, sys.stdout)
	EOF
chmod 0755 "$TMP/fakezizmor"
ZIZ_SETUP='
def put(rel, body="on: push\n"):
    p = os.path.join(s.SRC, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(body)
def run_z():
    try:
        s.run_zizmor([])
    except s.ToolError as e:
        return [e.code, str(e)]
    r = json.load(open(s.OUT + "/zizmor.sarif"))["runs"][0]
    return [0, r["tool"]["driver"].get("version"), len(r["results"]), r["properties"]["scanoria"].get("files"), sorted(os.listdir(s.OUT))]
'
export SCANORIA_ZIZMOR_BIN="$TMP/fakezizmor"
R=$(FAKE_MODE=3 st "$ZIZ_SETUP"'
put(".gitlab-ci.yml"); put("roles/x/tasks/action.yml", "- name: tâche\n")
print(json.dumps(run_z(), separators=(",", ":")))' 2> /dev/null)
expect "zizmor : aucun workflow (GitLab CI, tâches Ansible action.yml) → résultat vide" "$R" '[0,"0.0.1",0,0,["zizmor.sarif"]]'
for f in .github/workflows/ci.yml .forgejo/workflows/ci.yaml outil/action.yml; do
	R=$(FAKE_MODE=3 st "$ZIZ_SETUP"'
put(sys.argv[4], "name: x\nruns:\n  using: composite\n")
print(json.dumps(run_z()))' "$f" 2> /dev/null)
	expect "zizmor : $f présent mais illisible → erreur qui le nomme (G13)" "$R" \
		"[2, \"zizmor could not read any of the 1 workflow or action file(s), first: $f\"]"
done
R=$(FAKE_MODE=1 st "$ZIZ_SETUP"'print(run_z()[0])' 2> /dev/null)
expect "zizmor : autre code de sortie → échec de l'outil (code 2)" "$R" 2
R=$(st "$ZIZ_SETUP"'
put(".github/workflows/a.yml"); put(".forgejo/workflows/b.yaml"); put(".gitea/workflows/c.yml"); put(".forgejo/workflows/note.md")
os.symlink("/etc/passwd", s.SRC + "/.gitea/workflows/lien.yml")
run_z()
print(json.load(open(s.OUT + "/zizmor.sarif"))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])')
expect "zizmor : chemin d'un workflow Gitea remis relatif à /src" "$R" ".gitea/workflows/c.yml"
expect "zizmor : dossier, puis workflows Forgejo et Gitea ; ni lien ni .gitignore suivi" \
	"$(jq -c --arg w "$TMP/w/src" '[index("--collect=all") != null, (.[(index($w)):] | map(ltrimstr($w)))]' "$TMP/fake.json")" \
	'[true,["","/.forgejo/workflows/b.yaml","/.gitea/workflows/c.yml"]]'
unset SCANORIA_ZIZMOR_BIN
# Vrai zizmor quand il est installé (CI) : son comportement réel, pas celui du faux.
if command -v zizmor > /dev/null; then
	R=$(st "$ZIZ_SETUP"'
put(".gitlab-ci.yml")
print(run_z()[0], run_z()[2])' 2> /dev/null)
	expect "zizmor réel : dépôt GitLab CI seul → résultat vide" "$R" "0 0"
	R=$(st "$ZIZ_SETUP"'
put(".forgejo/workflows/ci.yml", "on: pull_request_target\njobs:\n  a:\n    runs-on: docker\n    steps:\n      - run: echo ${{ github.event.pull_request.title }}\n")
run_z()
r = json.load(open(s.OUT + "/zizmor.sarif"))["runs"][0]["results"]
print(sorted({(x["ruleId"], x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) for x in r if x["ruleId"] == "zizmor/template-injection"}))' 2> /dev/null)
	expect "zizmor réel : injection trouvée dans un workflow Forgejo" "$R" "[('zizmor/template-injection', '.forgejo/workflows/ci.yml')]"
fi

# Lint : fichiers retenus, liens et dossiers de dépendances écartés, bruit Forgejo filtré.
R=$(st '
import os
src = s.SRC
for rel, body in [("a.sh", "echo"), ("bin/run", "#!/usr/bin/env bash\necho"), ("bin/tool", "#!/usr/bin/python3\n"),
                  ("node_modules/x/b.sh", "echo"), ("Dockerfile", "FROM x"), ("img/api.Dockerfile", "FROM x"),
                  ("Containerfile.dev", "FROM x"), ("docs/Dockerfile.md", "x"),
                  (".github/workflows/ci.yml", "on: push"), (".forgejo/workflows/r.yaml", "on: push"), ("ci/other.yml", "x")]:
    p = os.path.join(src, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(body)
os.symlink("/etc/passwd", os.path.join(src, "lien.sh"))
os.symlink(os.path.join(src, "bin"), os.path.join(src, "lienrep"))
fj = s.convert_actionlint([
  {"kind": "runner-label", "filepath": ".forgejo/workflows/r.yaml", "line": 3, "column": 1, "message": "label \"docker\" is unknown."},
  {"kind": "syntax-check", "filepath": ".forgejo/workflows/r.yaml", "line": 4, "column": 1, "message": "unexpected key \"enable-openid-connect\" for \"job\" section."},
  {"kind": "expression", "filepath": ".gitea/workflows/r.yaml", "line": 5, "column": 1, "message": "undefined variable \"forge\". available variables are"},
  {"kind": "runner-label", "filepath": ".github/workflows/ci.yml", "line": 3, "column": 1, "message": "label \"docker\" is unknown."},
  {"kind": "../evil", "filepath": "../../etc/passwd", "line": 0, "message": "x"}], "1.7.12")
res = fj["runs"][0]["results"]
print(json.dumps([s.lint_targets("shellcheck"), s.lint_targets("hadolint"), s.lint_targets("actionlint"),
  [(r["ruleId"], (r.get("locations") or [{}])[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri")) for r in res],
  rc(s.convert_hadolint, {"x": 1}), rc(s.convert_shellcheck, [{"comments": None}])]))
')
expect "shellcheck : extensions et première ligne, ni lien ni node_modules" "$(jq -c '.[0]' <<< "$R")" '["a.sh","bin/run"]'
expect "hadolint : Dockerfile, <x>.Dockerfile, Containerfile.<x>" "$(jq -c '.[1]' <<< "$R")" '["Containerfile.dev","Dockerfile","img/api.Dockerfile"]'
expect "actionlint : dossiers de workflows seulement" "$(jq -c '.[2]' <<< "$R")" '[".forgejo/workflows/r.yaml",".github/workflows/ci.yml"]'
expect "actionlint : bruit Forgejo et Gitea écarté, GitHub gardé, chemin « .. » écarté" "$(jq -c '.[3]' <<< "$R")" '[["actionlint/runner-label",".github/workflows/ci.yml"],["actionlint/syntax-check",null]]'
expect "lint : sortie native malformée → code 2" "$(jq -c '.[4:]' <<< "$R")" '[2,2]'

# Moteurs lint de bout en bout avec un faux outil : sortie vide, type inattendu, plafond, ShellCheck absent.
cat > "$TMP/fakelint" <<-'EOF'
	#!/usr/bin/env python3
	import json, os, sys
	if "--version" in sys.argv:
	    print("version: 0.0.1"); sys.exit(0)
	mode = os.environ.get("FAKE_MODE", "ok")
	if mode == "empty":
	    sys.exit(0)
	if mode == "dict":
	    print(json.dumps({"x": 1})); sys.exit(0)
	files = sys.argv[sys.argv.index("--") + 1:]
	# 1.1.13 : tué comme par le noyau (limite mémoire) au-delà de 2 fichiers, ou sur s1.sh.
	if (mode == "killbig" and len(files) > 2) or (mode == "killone" and "s1.sh" in files):
	    os.kill(os.getpid(), 9)
	print(json.dumps({"comments": [{"file": f, "line": 1, "level": "warning", "code": 2086, "message": "m"} for f in files]}))
	EOF
chmod 0755 "$TMP/fakelint"
R=$(SCANORIA_SHELLCHECK_BIN="$TMP/fakelint" st '
import os
for i in range(3):
    open(os.path.join(s.SRC, "s%d.sh" % i), "w").write("echo")
s.LINT_MAX_FILES = 2
out = []
for mode in ("empty", "dict", "ok"):
    os.environ["FAKE_MODE"] = mode
    out.append(rc(s.run_shellcheck, []))
doc = json.load(open(os.path.join(s.OUT, "shellcheck.sarif")))
p = doc["runs"][0]["properties"]["scanoria"]
out += [len(doc["runs"][0]["results"]), p["files"], p["files_skipped"], p["truncated"]]
os.environ.pop("SCANORIA_SHELLCHECK_BIN")
os.environ["PATH"] = "/nonexistent"
out.append(rc(s.run_actionlint, []))
print(json.dumps(out, separators=(",", ":")))
')
expect "lint : sortie vide ou d'un autre type → code 2, plafond noté en couverture" "$R" '[2,2,0,2,2,1,true,2]'
R=$(SCANORIA_SHELLCHECK_BIN="$TMP/fakelint" st '
import os
for i in range(5):
    open(os.path.join(s.SRC, "s%d.sh" % i), "w").write("echo")
s.SHELLCHECK_BATCH = 5
out = []
os.environ["FAKE_MODE"] = "killbig"
out.append(rc(s.run_shellcheck, []))
out.append(len(json.load(open(os.path.join(s.OUT, "shellcheck.sarif")))["runs"][0]["results"]))
os.environ["FAKE_MODE"] = "killone"
out.append(rc(s.run_shellcheck, []))
doc = json.load(open(os.path.join(s.OUT, "shellcheck.sarif")))
p = doc["runs"][0]["properties"]["scanoria"]
out += [len(doc["runs"][0]["results"]), p["files"], p["files_skipped"], p["files_killed"]]
print(json.dumps(out, separators=(",", ":")))
')
expect "shellcheck : lot tué (SIGKILL) relancé par moitiés, résultats complets" "$(jq -c '.[:2]' <<< "$R")" '[0,5]'
expect "shellcheck : fichier seul tué → écarté et noté en couverture, le reste analysé" "$(jq -c '.[2:]' <<< "$R")" \
	'[0,4,4,1,["s1.sh"]]'
R=$(SCANORIA_SHELLCHECK_BIN="$TMP/fakelint" st '
import os
try:
    s.run(["/bin/sh", "-c", "kill -9 $$"])
    print("no error")
except s.ToolError as e:
    print(json.dumps([e.code, str(e)]))
')
expect "outil tué par SIGKILL → code 137, cause mémoire nommée" "$R" \
	'[137, "sh was killed by the kernel (SIGKILL): the memory limit of the module'"'"'s container was most likely reached"]'
grep -q '^COPY --from=shellcheck /bin/shellcheck /usr/local/bin/shellcheck$' "$ROOT/modules/actionlint/image/Containerfile" \
	&& ok "actionlint : ShellCheck livré dans l'image (scripts run:)" || ko "actionlint : ShellCheck absent de l'image"

# --- 4. Jeux de règles côté runner (rulesets.py) ------------------------------------------------
export SCANORIA_TEST_ROOT="$TMP/root"
mkdir -p "$TMP/root"
RS=$(python3 -I - "$PYLIB" <<-'EOF'
	import hashlib, json, os, sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import rulesets as rs
	from scanoria.common import Fail
	base = os.environ["SCANORIA_TEST_ROOT"] + "/scans"
	store = rs.store_dir(base)
	os.makedirs(store, exist_ok=True)
	def put(data):
	    sha = hashlib.sha256(data).hexdigest()
	    p = os.path.join(store, sha)
	    if not os.path.exists(p):
	        open(p, "wb").write(data)
	    return sha
	def man(engine, **kw):
	    spec = dict({"engine": engine, "mount": "/rules"}, **kw)
	    return {"id": engine, "scan": {"rulesets": spec}}
	def ref(slug, engine, data, version=1):
	    return {"slug": slug, "engine": engine, "version": version, "sha256": put(data)}
	def code(fn, *a):
	    try:
	        fn(*a)
	        return "OK"
	    except Fail as f:
	        return f.code
	og = b"rules:\n  - id: interne\n"
	out = {}
	out["ok"] = code(rs.load, {"rulesets": [ref("interne", "opengrep", og)]}, man("opengrep"), base)
	out["no-spec"] = code(rs.load, {"rulesets": [ref("interne", "opengrep", og)]}, {"id": "bandit", "scan": {}}, base)
	for i, bad in enumerate([{"slug": "../x"}, {"slug": "scanoria-base"}, {"slug": "Maj"}, {"engine": "semgrep"},
	                         {"sha256": "z" * 64}, {"version": 0}, {"version": True}]):
	    r = dict(ref("interne", "opengrep", og), **bad)
	    out["hostile-%d" % i] = code(rs.load, {"rulesets": [r]}, man("opengrep"), base)
	out["dup"] = code(rs.load, {"rulesets": [ref("a", "opengrep", og), ref("a", "opengrep", og)]}, man("opengrep"), base)
	out["missing"] = code(rs.load, {"rulesets": [{"slug": "a", "engine": "opengrep", "version": 1, "sha256": "e" * 64}]}, man("opengrep"), base)
	# Contenu altéré après coup : l'empreinte ne correspond plus.
	sha = put(b"rules: []\n")
	open(os.path.join(store, sha), "wb").write(b"rules: [x]\n")
	out["tampered"] = code(rs.load, {"rulesets": [{"slug": "a", "engine": "opengrep", "version": 1, "sha256": sha}]}, man("opengrep"), base)
	# Lien symbolique et lien physique dans la file.
	target = os.path.join(base, "cible")
	open(target, "wb").write(og)
	lsha = hashlib.sha256(og + b"#l\n").hexdigest()
	os.symlink(target, os.path.join(store, lsha))
	out["symlink"] = code(rs.load, {"rulesets": [{"slug": "a", "engine": "opengrep", "version": 1, "sha256": lsha}]}, man("opengrep"), base)
	hsha = put(og + b"#h\n")
	os.link(os.path.join(store, hsha), os.path.join(base, "second-lien"))
	out["hardlink"] = code(rs.load, {"rulesets": [{"slug": "a", "engine": "opengrep", "version": 1, "sha256": hsha}]}, man("opengrep"), base)
	big = b"rules:\n" + b"#" * (1 << 20)
	out["big"] = code(rs.load, {"rulesets": [ref("a", "opengrep", big)]}, man("opengrep"), base)
	out["nul"] = code(rs.load, {"rulesets": [ref("a", "opengrep", b"rules: []\n\x00")]}, man("opengrep"), base)
	out["gl-extend"] = code(rs.load, {"rulesets": [ref("g", "gitleaks", b'[extend]\npath = "/etc/gitleaks.toml"\n')]}, man("gitleaks", env="GITLEAKS_CONFIG"), base)
	gl = b'[extend]\nuseDefault = true\n'
	out["gl-two"] = code(rs.load, {"rulesets": [ref("g1", "gitleaks", gl), ref("g2", "gitleaks", gl + b"#2\n")]}, man("gitleaks", env="GITLEAKS_CONFIG"), base)
	loaded = rs.load({"rulesets": [ref("g1", "gitleaks", gl)]}, man("gitleaks", env="GITLEAKS_CONFIG"), base)
	out["gl-env"] = rs.env_of(man("gitleaks", env="GITLEAKS_CONFIG"), loaded)
	q = {"id": "interne-1", "metadata": {"id": "interne-1", "severity": "HIGH"}, "query": "package Cx\n"}
	for name, doc in (("kics-badid", {"queries": [dict(q, id="../x")]}), ("kics-extra", {"queries": [q], "x": 1}),
	                  ("kics-empty", {"queries": []}), ("kics-many", {"queries": [dict(q, id="q%d" % i) for i in range(501)]}),
	                  ("kics-dup", {"queries": [q, q]})):
	    out[name] = code(rs.load, {"rulesets": [ref("k", "kics", json.dumps(doc).encode())]}, man("kics"), base)
	out["kics-notjson"] = code(rs.load, {"rulesets": [ref("k", "kics", b"{")]}, man("kics"), base)
	k = rs.load({"rulesets": [ref("k", "kics", json.dumps({"queries": [q]}).encode())]}, man("kics"), base)
	dest = os.environ["SCANORIA_TEST_ROOT"] + "/staged"
	rs.stage(k + rs.load({"rulesets": [ref("o", "opengrep", og)]}, man("opengrep"), base), dest)
	files = []
	for r_, ds, fs in os.walk(dest):
	    for f in fs:
	        p = os.path.join(r_, f)
	        files.append("%s:%o" % (os.path.relpath(p, dest), os.stat(p).st_mode & 0o777))
	out["staged"] = sorted(files)
	out["digest"] = rs.digest_of(k)[0]["slug"]
	print(json.dumps(out))
	EOF
)
expect "jeu de règles valide chargé" "$(jq -r .ok <<< "$RS")" OK
expect "jeu pour un module qui n'en lit pas : refusé" "$(jq -r '."no-spec"' <<< "$RS")" E_RULESET_INVALID
expect "références hostiles (slug .., réservé, majuscules, moteur, empreinte, version)" \
	"$(jq -r '[."hostile-0", ."hostile-1", ."hostile-2", ."hostile-3", ."hostile-4", ."hostile-5", ."hostile-6"] | unique | join(",")' <<< "$RS")" E_RULESET_INVALID
expect "slug en double refusé" "$(jq -r .dup <<< "$RS")" E_RULESET_INVALID
expect "contenu absent de la file" "$(jq -r .missing <<< "$RS")" E_RULESET_MISSING
expect "contenu altéré (empreinte) refusé" "$(jq -r .tampered <<< "$RS")" E_RULESET_INVALID
expect "lien symbolique et lien physique dans la file refusés" "$(jq -r '.symlink + " " + .hardlink' <<< "$RS")" "E_RULESET_INVALID E_RULESET_INVALID"
expect "contenu de plus d'1 Mio ou avec octet nul refusé" "$(jq -r '.big + " " + .nul' <<< "$RS")" "E_RULESET_INVALID E_RULESET_INVALID"
expect "gitleaks : [extend] vers un fichier refusé" "$(jq -r '."gl-extend"' <<< "$RS")" E_RULESET_INVALID
expect "gitleaks : un seul jeu (GITLEAKS_CONFIG)" "$(jq -r '."gl-two"' <<< "$RS") $(jq -c '."gl-env"' <<< "$RS")" \
	'E_RULESET_INVALID {"GITLEAKS_CONFIG":"/rules/g1/gitleaks.toml"}'
expect "KICS : identifiant .., clé inconnue, liste vide ou trop longue, doublon, JSON invalide" \
	"$(jq -r '[."kics-badid", ."kics-extra", ."kics-empty", ."kics-many", ."kics-dup", ."kics-notjson"] | unique | join(",")' <<< "$RS")" E_RULESET_INVALID
expect "montage : KICS dépliés en requêtes, fichiers 0600 donnés au conteneur" "$(jq -c .staged <<< "$RS")" \
	'["k/interne-1/metadata.json:600","k/interne-1/query.rego:600","o/rules.yaml:600"]'

R=$(python3 -I - "$PYLIB" <<-'EOF'
	import json, sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import runner
	m = {"id": "semgrep", "version": "1.0.0", "scan": {"rulesets": {"engine": "semgrep", "mount": "/rules", "required": True}}}
	skip, rsets = runner.plan_rulesets({"id": "semgrep", "version": "1.0.0"}, m, "semgrep", "1.0.0")
	print(json.dumps([skip["status"], skip["error"]["code"], skip["error"]["class"], rsets]))
	m2 = {"id": "opengrep", "version": "1.0.0", "scan": {"rulesets": {"engine": "opengrep", "mount": "/rules"}}}
	skip, rsets = runner.plan_rulesets({"id": "opengrep", "rulesets": [{"slug": "a", "engine": "opengrep", "version": 1, "sha256": "e" * 64}]}, m2, "opengrep", "1.0.0")
	print(json.dumps([skip["status"], skip["error"]["code"], skip["error"]["class"]]))
	EOF
)
expect "runner : Semgrep sans jeu → ignoré (skipped, input)" "$(sed -n 1p <<< "$R")" '["skipped", "E_RULESET_NONE", "input", null]'
expect "runner : jeu absent de la file → erreur de classe input, jamais un résultat vide" "$(sed -n 2p <<< "$R")" '["error", "E_RULESET_MISSING", "input"]'

# --- 5. Demande validate-ruleset (helper, podman bouchon) ---------------------------------------
T="$TMP/hroot"
STUBS="$TMP/stubs"
CALLS="$TMP/calls.log"
mkdir -p "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/var/lib/scanoria/modules" "$T/var/lib/scanoria/scans/jobs/rulesets" \
	"$T/var/lib/scanoria/console" "$T/run/scanoria" "$T/etc/scanoria" "$T/opt/scanoria/current" "$STUBS"
echo 0.7.0 > "$T/opt/scanoria/current/VERSION"
mkdir -p "$T/usr/lib/scanoria/scan-tools"
cp -r "$SAST" "$T/usr/lib/scanoria/scan-tools/sast"
: > "$CALLS"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
# podman : journalise ; « run » écrit dans /out un SARIF avec un résultat par fichier
# de /src qui contient « eval(», et sort en 3 si les règles contiennent « INVALIDE ».
cat > "$STUBS/podman" <<-'EOF'
	#!/usr/bin/env python3
	import json, os, sys
	a = sys.argv[1:]
	open("@CALLS@", "a").write(json.dumps(["podman"] + a) + "\n")
	if not a or a[0] != "run":
	    sys.exit(0)
	vols = {}
	for i, x in enumerate(a):
	    if x == "--volume":
	        host, target, mode = a[i + 1].rsplit(":", 2)
	        vols[target] = host
	rules = "".join(open(os.path.join(r, f)).read() for r, _, fs in os.walk(vols["/rules"]) for f in fs)
	if "SANSSORTIE" in rules:
	    sys.exit(0)
	if "INVALIDE" in rules:
	    sys.stderr.write("invalid rule at line 2\n")
	    sys.exit(3)
	res = [{"ruleId": "candidate", "message": {"text": "x"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/src/" + f}}}]}
	       for f in sorted(os.listdir(vols["/src"])) if "eval(" in open(os.path.join(vols["/src"], f)).read()]
	json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "fake"}}, "results": res}]},
	          open(os.path.join(vols["/out"], "opengrep.sarif"), "w"))
	EOF
sed -i "s|@CALLS@|$CALLS|" "$STUBS/podman"
chmod 0755 "$STUBS/podman"
printf '#!/bin/sh\nexit 0\n' > "$STUBS/systemctl"
chmod 0755 "$STUBS/systemctl"
hx() {
	R=$("$HELPER" exec --origin cli --type validate-ruleset --params "$1" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
}
SHA=$(printf 'e%.0s' {1..64})
for bad in '{}' '{"engine": "bandit", "sha256": "'"$SHA"'"}' '{"engine": "opengrep", "sha256": "E'"${SHA:1}"'"}' \
	'{"engine": "opengrep", "sha256": "'"$SHA"'", "samples": [{"name": "../x", "content": ""}]}' \
	'{"engine": "opengrep", "sha256": "'"$SHA"'", "samples": [{"name": "a.py", "content": "", "path": "/etc"}]}' \
	'{"engine": "opengrep", "sha256": "'"$SHA"'", "extra": 1}'; do
	hx "$bad"
	expect "validate-ruleset hostile refusée : $bad" "$(jq -r .code <<< "$R")" E_SCHEMA
done
hx "{\"engine\": \"opengrep\", \"sha256\": \"$SHA\", \"samples\": $(python3 -c 'import json; print(json.dumps([{"name": "s%d.py" % i, "content": ""} for i in range(11)]))')}"
expect "validate-ruleset : plus de 10 exemples refusés" "$(jq -r .code <<< "$R")" E_SCHEMA
hx "{\"engine\": \"opengrep\", \"sha256\": \"$SHA\", \"samples\": [{\"name\": \"a.py\", \"content\": \"$(printf 'x%.0s' {1..8200})\"}]}"
expect "validate-ruleset : exemple de plus de 8 Kio refusé" "$(jq -r .code <<< "$R")" E_SCHEMA
hx "{\"engine\": \"opengrep\", \"sha256\": \"$SHA\"}"
expect "validate-ruleset : module du moteur non installé" "$(jq -r .code <<< "$R")" E_RULESET_ENGINE_MISSING

python3 -I - "$PYLIB" "$ROOT/modules/opengrep/module.yaml" <<-'EOF'
	import sys, yaml
	sys.path.insert(0, sys.argv[1])
	from scanoria import common, modules
	m = yaml.safe_load(open(sys.argv[2], encoding="utf-8"))
	m.pop("image_pending", None)
	m["image"] = "ghcr.io/exemple/opengrep@sha256:" + "a" * 64
	reg = modules.load_registry()
	reg["modules"]["opengrep"] = {"manifest": m, "status": "healthy", "enabled": True, "installed_at": "2026-11-25T00:00:00Z",
	                              "options": {}, "accepted": "none"}
	common.write_json(modules.REGISTRY, reg, 0o600, group_scanoria=False)
	EOF
STORE="$T/var/lib/scanoria/scans/jobs/rulesets"
put() { local sha; sha=$(printf '%s' "$1" | sha256sum | cut -d' ' -f1); printf '%s' "$1" > "$STORE/$sha"; chmod 0600 "$STORE/$sha"; echo "$sha"; }
hx "{\"engine\": \"opengrep\", \"sha256\": \"$SHA\"}"
expect "validate-ruleset : contenu absent → refus motivé, sans lancer le moteur" "$(jq -c '[.code, .output.ok, (.output.errors[0] | test("missing"))]' <<< "$R") $(grep -c '"run"' "$CALLS" || true)" '["OK",false,true] 0'
GOOD=$(put $'rules:\n  - id: candidate\n    pattern: eval(...)\n')
hx "{\"engine\": \"opengrep\", \"sha256\": \"$GOOD\", \"samples\": [{\"name\": \"positif.py\", \"content\": \"eval(x)\\n\"}, {\"name\": \"negatif.py\", \"content\": \"print(x)\\n\"}]}"
expect "validate-ruleset : règles acceptées, résultats par exemple" "$(jq -c '[.code, .output.ok, .output.module, .output.samples]' <<< "$R")" \
	'["OK",true,"opengrep",[{"name":"positif.py","matches":1},{"name":"negatif.py","matches":0}]]'
RUN=$(grep '"run"' "$CALLS" | tail -1)
expect "validate-ruleset : conteneur sans réseau, lecture seule, /rules et /src en lecture seule" \
	"$(jq -r '[(index("--network=none") != null), (index("--read-only") != null), (index("--cap-drop=ALL") != null),
	  ([.[] | select(test(":/rules:ro$"))] | length), ([.[] | select(test(":/src:ro$"))] | length), (index("--builtin=false") != null)] | map(tostring) | join(" ")' <<< "$RUN")" \
	"true true true 1 1 true"
BAD=$(put $'rules:\n  - id: INVALIDE\n')
hx "{\"engine\": \"opengrep\", \"sha256\": \"$BAD\"}"
expect "validate-ruleset : règles refusées par le moteur (code 3)" "$(jq -c '[.code, .output.ok, (.output.errors[0] | test("invalid rule"))]' <<< "$R")" '["OK",false,true]'
NOKEY=$(put $'foo: 1\n')
hx "{\"engine\": \"opengrep\", \"sha256\": \"$NOKEY\"}"
expect "validate-ruleset : contrôle statique refait par le helper" "$(jq -c '[.code, .output.ok]' <<< "$R")" '["OK",false]'
NOOUT=$(put $'rules:\n  - id: SANSSORTIE\n')
hx "{\"engine\": \"opengrep\", \"sha256\": \"$NOOUT\"}"
expect "validate-ruleset : sortie absente → refus motivé (jamais un succès vide)" "$(jq -c '[.code, .output.ok]' <<< "$R")" '["OK",false]'
LEFT=$(find "$T/var/lib/scanoria/modules/work" -mindepth 1 -maxdepth 1 2> /dev/null | wc -l)
expect "validate-ruleset : répertoire de travail supprimé" "$LEFT" 0

# --- 6. Registres -------------------------------------------------------------------------------
R=$(python3 -I - "$PYLIB" "$ROOT" <<-'EOF'
	import json, os, re, sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import common, helper
	root = sys.argv[2]
	codes = ["E_RULESET_INVALID", "E_RULESET_MISSING", "E_RULESET_NONE", "E_RULESET_ENGINE_MISSING"]
	shared = open(os.path.join(root, "webui/shared/schemas.ts"), encoding="utf-8").read()
	result = json.load(open(os.path.join(root, "src/rootfs/usr/share/scanoria/requests/result.schema.json")))
	fr = open(os.path.join(root, "webui/i18n/locales/fr.ts"), encoding="utf-8").read()
	print("validate-ruleset" in common.REQUEST_TYPES, "validate-ruleset" in helper.ACTIONS, "validate-ruleset" in helper.TIMEOUTS,
	      "'validate-ruleset'" in shared, os.path.isfile(os.path.join(root, "src/rootfs/usr/share/scanoria/requests/validate-ruleset.schema.json")),
	      all(c in common.ALL_CODES for c in codes), all(("'%s'" % c) in shared for c in codes),
	      all(c in json.dumps(result) for c in codes), all(("%s:" % c) in fr for c in codes))
	EOF
)
expect "registres : type validate-ruleset et codes E_RULESET_* déclarés partout" "$R" "True True True True True True True True True"

echo
echo "b31-sast : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
