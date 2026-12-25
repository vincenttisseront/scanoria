#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Compare un SARIF d'Opengrep aux annotations des fichiers d'essai (1.5.1, Q1).

Usage : opengrep_cases.py <sarif> <dossier des sources>

« ruleid: X » annonce un résultat de X sur la ligne qui suit, « ok: X » son
absence. Pour chaque règle citée dans un fichier, tout autre résultat de cette
règle dans ce fichier est une erreur. Un résultat de forme enrichi du chemin de
la donnée compte aussi pour la règle de teinte (scanoria/flow-rule).
« flow: fichier:ligne » exige en plus que le chemin parte de là.
Une ligne par écart, code 1 s'il y en a."""
import json
import os
import re
import sys

NOTE = re.compile(r"(?:#|//)\s*(ruleid|ok|flow):\s*(\S+)")


def expected(path):
    want, cited, flows, pending = set(), set(), {}, []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            m = NOTE.search(line)
            if m:
                pending.append((m.group(1), m.group(2)))
                continue
            for kind, value in pending:
                if kind == "flow":
                    flows[n] = value
                    continue
                cited.add(value)
                if kind == "ruleid":
                    want.add((value, n))
            pending = []
    return want, cited, flows


def origin(res):
    try:
        loc = res["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]["physicalLocation"]
        return "%s:%d" % (loc["artifactLocation"]["uri"], loc["region"]["startLine"])
    except (KeyError, IndexError):
        return None


def main(sarif, root):
    got, flow = {}, {}
    with open(sarif, encoding="utf-8") as f:
        doc = json.load(f)
    for run in doc["runs"]:
        for res in run["results"]:
            loc = res["locations"][0]["physicalLocation"]
            uri, line = loc["artifactLocation"]["uri"], loc["region"]["startLine"]
            for rule in {res["ruleId"], (res.get("properties") or {}).get("scanoria/flow-rule")} - {None}:
                got.setdefault(uri, set()).add((rule, line))
            if origin(res):
                flow.setdefault((uri, line), set()).add(origin(res))
    bad, cases = [], 0
    for base, _, names in os.walk(root):
        for name in sorted(names):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            want, cited, flows = expected(path)
            cases += len(want)
            seen = {(r, n) for r, n in got.get(rel, set()) if r in cited}
            bad += ["manqué : %s %s:%d" % (r, rel, n) for r, n in sorted(want - seen)]
            bad += ["en trop : %s %s:%d" % (r, rel, n) for r, n in sorted(seen - want)]
            bad += ["chemin : %s:%d part de %s, pas de %s" % (rel, n, sorted(flow.get((rel, n), set())), v)
                    for n, v in sorted(flows.items()) if v not in flow.get((rel, n), set())]
    print("\n".join(bad) if bad else "%d cas" % cases)
    return 1 if bad or not cases else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
