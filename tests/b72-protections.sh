#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b72-protections — 1.6.5 (Q7), côté runner, sans root ni conteneur : les
# fonctions de protection du projet deviennent des copies des règles de suivi
# d'Opengrep ; seul un résultat que la copie ne trouve plus est annoté, jamais
# supprimé ; un doute (délai, mémoire, second chemin) n'annote rien ; les
# fonctions traversées par la valeur sont relevées pour la console.
# Le vrai moteur est essayé par b31-live. Dépendances : bash, python3 (≥ 3.11), python3-yaml.

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root" "$TMP/src" "$TMP/rules/scanoria-sanitizers" "$TMP/rules/interne"
export SCANORIA_TEST_ROOT="$TMP/root"
cat > "$TMP/src/a.js" <<-'EOF'
	function h(req, res) {
	  const raw = req.query.d;
	  const v = quoteArg(raw);
	  const w = lib.trimAll(v, 3);
	  exec('ls ' + w);
	  exec('ls ' + quoteArg(req.query.d));
	}
EOF
{
	printf 'rules: []\nscanoria-sanitizers:\n'
	printf '  - %s\n' 'javascript CWE-78 quoteArg' 'python CWE-78 app.clean' 'php CWE-79 Outils::net' 'javascript CWE-918 allowUrl'
	# Lignes douteuses : toutes ignorées.
	printf '  - %s\n' 'javascript CWE-78 if' 'javascript CWE-78 A::b' 'php CWE-78 a.b' 'ruby CWE-78 x' 'python CWE-78 x(...)' 'python CWE-78 x"; y' 'python CWE-78 é'
} > "$TMP/rules/scanoria-sanitizers/rules.yaml"
printf 'rules: []\n' > "$TMP/rules/interne/rules.yaml"

cat > "$TMP/t.py" <<-'EOF'
	import json, re, sys
	import yaml
	root, tmp = sys.argv[1:3]
	sys.path[:0] = [root + "/src/rootfs/usr/lib/scanoria/scan-tools/sast", root + "/src/rootfs/usr/lib/scanoria/py"]
	import sast_run as s
	from scanoria import rulesets, sourcecontext
	from scanoria.common import Fail
	s.SRC, s.RULES = tmp + "/src", tmp + "/rules"
	bad = 0
	def expect(name, got, want):
	    global bad
	    good = got == want
	    bad += not good
	    print("%s %s" % ("ok  " if good else "FAIL", name) + ("" if good else "\n     obtenu  : %r\n     attendu : %r" % (got, want)))

	# --- 1. Liste des fonctions et copies de règles
	names = s.project_sanitizers()
	expect("lignes douteuses ignorées", names, {("javascript", "CWE-78"): ["quoteArg"], ("python", "CWE-78"): ["app.clean"], ("php", "CWE-79"): ["Outils::net"], ("javascript", "CWE-918"): ["allowUrl"]})
	expect("la liste n'est pas un jeu de règles", [n for n, _ in s.grep_configs("opengrep", False)], ["interne"])
	expect("aucune liste : aucune fonction", s.project_sanitizers(tmp + "/src"), {})
	base = s.read_text(s.BUILTIN_OPENGREP)
	text, touched = s.sanitized_rules(base, names)
	copies = {r["id"]: r for r in yaml.safe_load(text)["rules"]}
	origin = {r["id"]: r for r in yaml.safe_load(base)["rules"]}
	expect("règles copiées : langue et faille", sorted(copies), sorted(r + "--projet" for r in ("scanoria-js-taint-command", "scanoria-js-taint-ssrf", "scanoria-php-taint-xss", "scanoria-python-taint-command")))
	expect("fonctions par règle", touched["scanoria-php-taint-xss"], ["Outils::net"])
	def pats(rule):
	    return [p["pattern"] for p in rule.get("pattern-sanitizers", []) if "pattern" in p]
	expect("nom simple : appel et méthode", pats(copies["scanoria-js-taint-command--projet"])[:2], ["quoteArg(...)", "$OBJ.quoteArg(...)"])
	expect("nom qualifié : tel quel", pats(copies["scanoria-python-taint-command--projet"])[0], "app.clean(...)")
	expect("règle sans protection connue : bloc ajouté", pats(copies["scanoria-js-taint-ssrf--projet"])[0], "allowUrl(...)")
	same = lambda r: {k: v for k, v in r.items() if k not in ("id", "pattern-sanitizers")}
	expect("le reste de la règle est inchangé", all(same(c) == same(origin[i[:-8]]) for i, c in copies.items()), True)
	whole = s.sanitized_rules(base, {(l, "CWE-%d" % c): ["f"] for l in ("javascript", "python", "java", "go", "php") for c in (22, 78, 79, 89, 95, 98, 502, 601, 918)})[0]
	expect("toutes les règles de suivi ont leur copie", len(yaml.safe_load(whole)["rules"]), sum(r.get("mode") == "taint" for r in origin.values()))
	# Une clé répétée est lue par PyYAML mais refusée par Opengrep.
	expect("une seule liste de protections par règle", {b.count("\n    pattern-sanitizers:\n") for b in whole.split("\n  - id: ")[1:]}, {1})
	expect("aucune fonction : aucune copie", s.sanitized_rules(base, {}), ("", {}))

	# --- 2. Annotation
	R = "scanoria-js-taint-command"
	def res(rule, line, **kw):
	    return dict({"ruleId": rule, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.js"}, "region": {"startLine": line}}}], "codeFlows": [{}]}, **kw)
	def doc(results, notes=()):
	    rules = [{"id": i, "properties": {"tags": ["CWE-78: x"]}} for i in (R, R + "--projet", "forme", "scanoria-js-taint-command-2")]
	    return {"runs": [{"tool": {"driver": {"rules": rules}}, "results": results, "invocations": [{"toolExecutionNotifications": [{"message": {"text": n}} for n in notes]}]}]}
	def mark(d, late=()):
	    s.mark_sanitized(d, {R: ["quoteArg"]}, set(late))
	    return [(r["ruleId"], (r.get("properties") or {}).get("scanoria/not-applicable")) for r in d["runs"][0]["results"]]
	P = "project-sanitizer"
	d = doc([res(R, 1), res(R, 2), res(R + "--projet", 2), res("forme", 1)])
	expect("annoté seulement si la copie ne le trouve plus", mark(d), [(R, P), (R, None), ("forme", None)])
	expect("copies retirées des règles du rapport", [r["id"] for r in d["runs"][0]["tool"]["driver"]["rules"]], [R, "forme", "scanoria-js-taint-command-2"])
	expect("copie signalée par le moteur : rien n'est annoté", mark(doc([res(R, 1)], ["Timeout for rule " + R + "--projet"])), [(R, None)])
	expect("copie en retard dans une autre passe : rien", mark(doc([res(R, 1)]), ["Timeout " + R + "--projet"]), [(R, None)])
	expect("mémoire dépassée : rien", mark(doc([res(R, 1)], ["Out of memory"])), [(R, None)])
	def joined(*flows):
	    d = doc([{k: v for k, v in res("forme", 1).items() if k != "codeFlows"}] + list(flows))
	    s.join_flows(d)
	    return [(r["ruleId"], (r.get("properties") or {}).get("scanoria/not-applicable")) for r in d["runs"][0]["results"]]
	safe = {"properties": {"scanoria/not-applicable": P, "scanoria/only-protected": True}}
	expect("la règle de forme hérite de l'annotation", joined(res(R, 1, **safe)), [("forme", P)])
	expect("un second chemin sans protection la retire", joined(res(R, 1, **safe), res("scanoria-js-taint-command-2", 1)), [("forme", None)])

	mixed = {"properties": {"scanoria/not-applicable": P, "scanoria/only-protected": False}}
	expect("une autre variable au même endroit : la règle de forme reste", joined(res(R, 1, **mixed)), [("forme", None)])
	def alone(*texts):
	    return s.only_protected({"codeFlows": [{"threadFlows": [{"locations": [{"location": {"physicalLocation": {"region": {"snippet": {"text": t}}}}} for t in texts]}]}]}, ["quoteArg", "Outils::net"])
	expect("seule la valeur protégée atteint l'appel", [alone(*t) for t in (("q", "'ls ' + quoteArg(req.query.d)"), ("q", "v", "'ls ' + v"), ("q", "v", "`ls ${v}`"), ("q", "v", 'f"ls {v} it\'s"'), ("$q", "$v", '"ls $v"'), ("q", "'a' . Outils::net($_GET['x'])"), ("q", "'a' + lib.quoteArg(v)"))], [True] * 7)
	expect("autre variable, autre appel ou chemin absent : non", [alone(*t) for t in (("q", "'ls ' + x + quoteArg(q)"), ("q", "v", "`ls ${v} ${x}`"), ("q", "v", "'ls ' + clean(v)"), ("q", "v", '"ls $v $x"'), ())], [False] * 5)

	# --- 3. Fonctions traversées par la valeur
	def step(line, text, start=None):
	    col = (start or s.source_line("a.js", line, {}).index(text)) + 1
	    return {"location": {"physicalLocation": {"artifactLocation": {"uri": tmp + "/src/a.js"}, "region": {"startLine": line, "startColumn": col, "endColumn": col + len(text), "snippet": {"text": text}}}}}
	calls = s.flow_calls([step(2, "req.query"), step(2, "raw"), step(3, "v"), step(4, "w"), step(5, "'ls ' + w")], {})
	expect("fonctions entre deux variables, jamais l'appel dangereux", calls, [[], [], ["quoteArg"], ["lib.trimAll"], []])
	expect("fonction dans l'appel dangereux", s.flow_calls([step(6, "req.query"), step(6, "'ls ' + quoteArg(req.query.d)")], {}), [["quoteArg"], ["quoteArg"]])
	expect("fichier absent, lien ou ligne hors du fichier : rien", [s.source_line(*a, {}) for a in (("../a", 1), ("absent", 1), ("a.js", 99))], ["", "", ""])
	flow = {"codeFlows": [{"threadFlows": [{"locations": [step(2, "req.query"), step(3, "v"), step(5, "'ls ' + w")]}]}]}
	s.tidy_flow(flow)
	expect("SARIF : fonctions portées par l'étape", [l.get("properties") for l in flow["codeFlows"][0]["threadFlows"][0]["locations"]], [None, None, None])

	# --- 4. Runner
	def noted(tool, value, sanitizers):
	    d = {"runs": [{"results": [{"ruleId": "x", "properties": {"scanoria/not-applicable": value}}]}]}
	    sourcecontext.annotate(d, tmp + "/src", tool, sanitizers)
	    return d["runs"][0]["results"][0]["properties"].get("scanoria/not-applicable")
	expect("annotation gardée si la tâche portait les fonctions", noted("opengrep", P, True), P)
	expect("sinon retirée, comme toute autre raison venue d'un outil", [noted("opengrep", P, False), noted("semgrep", P, True), noted("opengrep", "loopback", True)], [None, None, None])
	try:
	    rulesets.load({"rulesets": [{"slug": rulesets.SANITIZERS, "engine": "semgrep", "version": 1, "sha256": "0" * 64}]}, {"id": "semgrep", "scan": {"rulesets": {"engine": "semgrep", "mount": "/rules"}}}, tmp)
	    got = None
	except Fail as e:
	    got = str(e)
	expect("liste refusée pour un autre moteur", got, "project sanitizers are read by opengrep only")
	print("%d échec(s)" % bad)
	sys.exit(1 if bad else 0)
EOF
python3 -I "$TMP/t.py" "$ROOT" "$TMP"
