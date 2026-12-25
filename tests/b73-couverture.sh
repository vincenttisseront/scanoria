#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b73-couverture — 1.6.6 (Q2), côté runner, sans root ni conteneur : règles
# comptées par langage et type de faille sans analyseur YAML, comparées à une
# vraie lecture du YAML ; défauts témoins posés dans une copie temporaire,
# jamais dans les sources, jamais dans les résultats, jamais exécutés ; un
# moteur en échec ne conclut rien. Le vrai moteur est essayé par b31-live.
# Dépendances : bash, python3 (≥ 3.11), python3-yaml.

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/src/app" "$TMP/src/front/tests" "$TMP/src/lib" "$TMP/out" "$TMP/tmp"
touch "$TMP/src/app/a.py" "$TMP/src/app/b.py" "$TMP/src/c.py" "$TMP/src/lib/A.java" "$TMP/src/main.rb"
touch "$TMP/src/front/tests/"{a,b,c}.js "$TMP/src/front/i.jsx"
printf 'lib/\n' > "$TMP/src/.semgrepignore"

cat > "$TMP/t.py" <<-'EOF'
	import json, os, sys, tempfile, time
	import yaml
	root, tmp = sys.argv[1:3]
	sys.path[:0] = [root + "/src/rootfs/usr/lib/scanoria/scan-tools/sast"]
	import sast_run as s
	s.SRC, s.OUT, s.GREP_WORK = tmp + "/src", tmp + "/out", tmp
	tempfile.tempdir = tmp + "/tmp"
	bad = 0
	def expect(name, got, want):
	    global bad
	    good = got == want
	    bad += not good
	    print("%s %s" % ("ok  " if good else "FAIL", name) + ("" if good else "\n     obtenu  : %r\n     attendu : %r" % (got, want)))

	# --- 1. Règles par langage
	def truth(text):
	    out = {}
	    for r in yaml.safe_load(text)["rules"]:
	        for lang in {s.RULE_LANGUAGES.get(x, x) for x in r["languages"]} - {"generic", "regex"}:
	            e = out.setdefault(lang, {"rules": 0, "cwes": {}})
	            e["rules"] += 1
	            c = r.get("metadata", {}).get("cwe", [])
	            for w in {x.split(":")[0] for x in ([c] if isinstance(c, str) else c)}:
	                e["cwes"][w] = e["cwes"].get(w, 0) + 1
	    return out
	base = s.read_text(s.BUILTIN_OPENGREP)
	expect("règles maison : même compte qu'une vraie lecture du YAML", s.rule_languages(base), (truth(base), 0))
	own = """# jeu interne
	rules:
	- id: a
	  message: "languages: [java]"
	  languages:
	    - "ts"
	    - golang   # Go
	  metadata:
	    category: security
	    cwe:
	      - "CWE-89: SQL"
	      - 'CWE-564: Hibernate'
	  pattern: $X
	- languages: [py, generic]
	  id: b
	  metadata: {cwe: "CWE-78"}
	  pattern: CWE-999
	- id: d
	  message: |
	    languages: [javascript]
	    metadata: {cwe: CWE-89}
	  languages: [go]
	  metadata: {cwe: CWE-22}
	- id: c
	  languages: [regex]
	  pattern-regex: x
	"""
	expect("autres écritures : liste, guillemets, alias, première clé", s.rule_languages(own), (truth(own), 0))
	expect("« c# » n'est pas un commentaire", sorted(s.rule_languages("rules:\n  - id: a\n    languages: [c#, 'py'] # note\n  - id: b\n    languages:\n      - \"c++\" # note\n      # seule\n      - ts\n")[0]), ["cpp", "csharp", "python", "typescript"])
	expect("règle au langage illisible : comptée à part", s.rule_languages("rules:\n  - id: a\n    languages: *l\n"), ({}, 1))
	expect("fichier sans liste lisible", [s.rule_languages(x) for x in ("rules: []\n", "rules: [{id: a}]\n", "")], [({}, 0), ({}, 1), ({}, 0)])

	# --- 2. Défauts témoins
	W = s.read_json(s.WITNESSES)["languages"]
	builtin = truth(base)
	expect("un témoin seulement pour une faille que les règles maison cherchent", [(l, c) for l, w in W.items() for c in w["cases"] if c not in builtin[l]["cwes"]], [])
	expect("toute faille des règles maison a un témoin, sauf les secrets", [(l, c) for l, e in builtin.items() for c in e["cwes"] if l in W and c != "CWE-798" and c not in W[l]["cases"]], [])
	expect("dossier principal du langage, hors tests", s.witness_dirs(W), {"python": "app", "java": "lib", "javascript": "front"})

	seen = {}
	def engine(rc, hits):
	    def run(argv, cwd=None, timeout=None, stdout=None):
	        tree = argv[-1]
	        seen.update(argv=argv, timeout=timeout, files=sorted(os.path.relpath(os.path.join(d, f), tree) for d, _, fs in os.walk(tree) for f in fs),
	                    ignore=open(tree + "/.semgrepignore").read(), src=tree.startswith(s.SRC))
	        if rc in (0, 1):
	            with open(argv[argv.index("--sarif-output") + 1], "w") as f:
	                json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "o", "rules": [{"id": "x." + c, "properties": {"tags": [c + ": t"]}} for c in ("CWE-89", "CWE-78")]}},
	                    "results": [{"ruleId": "x." + c, "message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": tree + "/" + p}, "region": {"startLine": 1}}}]} for c, p in hits]}]}, f)
	        return rc
	    return run
	argv = ["opengrep", "scan", "--config", "a.yaml", s.SRC]
	expected = {"python": {"CWE-89": 3, "CWE-78": 1, "CWE-798": 1}, "java": {"CWE-89": 1}, "go": {"CWE-89": 1}}
	s.run = engine(1, [("CWE-89", "app/scanoria_temoin_cwe_89.py"), ("CWE-89", "app/scanoria_temoin_cwe_78.py")])
	got = s.run_witnesses(argv, expected)
	expect("trouvé seulement par une règle de la même faille", got, {"python": {"dir": "app", "found": {"CWE-78": False, "CWE-89": True}}, "java": {"dir": "lib", "found": {"CWE-89": False}}})
	expect("copie réduite : témoins et .semgrepignore, rien d'autre", seen["files"], [".semgrepignore", "app/scanoria_temoin_cwe_78.py", "app/scanoria_temoin_cwe_89.py", "lib/scanoria_temoin_cwe_89.java"])
	expect("mêmes réglages que le projet, délai borné, mêmes règles", [seen["ignore"], seen["timeout"], seen["argv"][:4], seen["src"]], ["lib/\n", 90, argv[:4], False])
	expect("copie et sortie supprimées, sources intactes", [os.listdir(tmp + "/tmp"), os.listdir(s.OUT), sorted(os.listdir(s.SRC + "/app"))], [[], [], ["a.py", "b.py"]])
	s.run = engine(2, [])
	expect("moteur en échec : rien n'est conclu", s.run_witnesses(argv, expected), None)
	cov = s.code_coverage(argv, [("scanoria-base", s.BUILTIN_OPENGREP)], time.monotonic())
	expect("échec dit comme tel, règles gardées", [cov["witness"], cov["languages"]["go"]["rules"], "witness" in cov["languages"]["python"]], ["failed", builtin["go"]["rules"], False])
	def refuse(*a, **k):
	    raise AssertionError("aucun essai attendu")
	s.run = refuse
	with open(tmp + "/own.yaml", "w") as f:
	    f.write(own)
	cov = s.code_coverage(argv, [("interne", tmp + "/own.yaml")], time.monotonic())
	expect("jeux de règles seuls : comptés, sans témoin", [cov["witness"], sorted(cov["languages"]), cov["languages"]["go"]["cwes"]], ["done", ["go", "python", "typescript"], {"CWE-89": 1, "CWE-564": 1, "CWE-22": 1}])
	s.run = refuse
	cov = s.code_coverage(argv, [("scanoria-base", s.BUILTIN_OPENGREP)], time.monotonic() - s.MODULE_BUDGET)
	expect("analyse déjà longue : essai non lancé, dit en échec", cov["witness"], "failed")
	print("%d échec(s)" % bad)
	sys.exit(1 if bad else 0)
EOF
python3 -I "$TMP/t.py" "$ROOT" "$TMP"
