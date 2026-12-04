#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b59-historique — résultats vus seulement dans l'historique Git (1.1.11), sans
# root ni conteneur : runner.annotate_history marque « scanoria/historical » les
# résultats SARIF d'un module qui lit l'historique (gitleaks) dont le fichier
# n'existe plus dans l'arbre analysé ; un fichier présent, un lien symbolique,
# un chemin hostile (« .. », absolu hors /src) ou illisible ne l'est jamais ;
# une sortie illisible reste intacte.
# Dépendances : bash, python3.

# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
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

python3 -I -B - "$PYLIB" << 'PYEOF' | report || ko "bloc Python interrompu"
import json, os, sys, tempfile
sys.path.insert(0, sys.argv[1])
from scanoria import runner
def check(label, cond): print(("ok " if cond else "ko ") + label)

d = tempfile.mkdtemp()
src = os.path.join(d, "src")
os.makedirs(os.path.join(src, "app"))
open(os.path.join(src, "app", "present.py"), "w").write("x = 1\n")
os.symlink("/etc", os.path.join(src, "lien"))
def res(uri, extra=None):
    r = {"ruleId": "generic-api-key", "message": {"text": "m"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 3}}}],
         "partialFingerprints": {"commitSha": "1a2b3c4d5e6f7a8b9c0d1a2b3c4d5e6f7a8b9c0d"}}
    if extra: r.update(extra)
    return r
doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": [
    res("app/present.py"), res("app/disparu.py"), res("./ancien/rapport.md"), res("lien/passwd"),
    res("../hors/arbre.py"), res("/src/app/present.py"), res("file:///src/app/disparu2.py"), res(""),
    {"ruleId": "x", "message": {"text": "sans emplacement"}},
    res("app/autre.py", {"properties": {"tags": ["t"]}}),
]}]}
path = os.path.join(d, "result.sarif")
open(path, "w").write(json.dumps(doc))
n = runner.annotate_history(path, src)
out = json.load(open(path))["runs"][0]["results"]
flag = [bool((r.get("properties") or {}).get("scanoria/historical")) for r in out]
check("4 résultats marqués « historique » (fichiers absents de l'arbre)", n == 4)
check("fichier présent : jamais historique (relatif et /src/…)", flag[0] is False and flag[5] is False)
check("fichiers absents : historiques (relatif, ./, file:///src/)", flag[1] and flag[2] and flag[6] and flag[9])
check("lien symbolique : dans le doute, jamais historique", flag[3] is False)
check("chemin hostile « .. » ou vide, sans emplacement : jamais historique", flag[4] is False and flag[7] is False and flag[8] is False)
check("propriétés existantes conservées", out[9]["properties"].get("tags") == ["t"])
check("commit d'origine laissé intact (partialFingerprints)", out[1]["partialFingerprints"]["commitSha"].startswith("1a2b3c4d"))
check("sortie relue : toujours du SARIF 2.1.0 valide pour le contrat G2",
      runner._check_output(open(path, "rb").read(), "/out/result.sarif", "sarif", "2.1.0") == 10)

bad = os.path.join(d, "bad.sarif")
open(bad, "w").write("{pas du json")
check("sortie illisible : rien marqué, fichier intact", runner.annotate_history(bad, src) == 0 and open(bad).read() == "{pas du json")
check("arbre absent : rien marqué", runner.annotate_history(path, os.path.join(d, "absent")) == 0)
PYEOF

PASS=$(grep -c '^+' "$TMP/tally" || true)
FAIL=$(grep -c '^-' "$TMP/tally" || true)
echo
echo "b59 : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
