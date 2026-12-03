#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b58-activite — journal d'activité des analyses (1.1.8), sans root ni conteneur :
#   1. activity.Journal : une ligne JSON par étape, numérotée et horodatée,
#      secrets masqués (valeur exacte et ajoutés en cours de route), ANSI et
#      caractères de contrôle retirés, barres de progression réduites, lignes
#      bornées, taille totale bornée avec une seule ligne « tronqué », code
#      d'étape et clés de données hostiles refusés ;
#   2. LineSplitter et run_logged : la ligne en cours d'écriture reste en
#      réserve (un secret à moitié écrit n'est jamais publié), rendue à la fin ;
#   3. schedule.run_all : attentes « dépendances » et « ressources » signalées
#      une seule fois par module, sans changer l'ordonnancement ;
#   4. progress.json : un module prévu (état « ok » du plan) n'est jamais
#      « Réussi » avant d'avoir fini ; un module repris du cache est marqué.
# Dépendances : bash, python3.

# shellcheck disable=SC2016,SC2015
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
py() { python3 -I -B - "$PYLIB" "$@" || echo "ko bloc Python interrompu (code $?)"; }

# --- 1. Journal ---------------------------------------------------------------------------------
py << 'PYEOF' | report
import json, os, sys, tempfile
sys.path.insert(0, sys.argv[1])
from scanoria import activity
def check(label, cond): print(("ok " if cond else "ko ") + label)
d = tempfile.mkdtemp()
SECRET = "glpat-TOPSECRETVALUE123"
j = activity.Journal(d, [SECRET])
j.emit("job.start", planned=3, runnable=2, source="git")
j.emit("source.error", level="error", code="E_SOURCE_AUTH", message="denied for https://u:%s@forge.exemple.test/x" % SECRET)
j.output("gitleaks", ["\x1b[31mrouge\x1b[0m " + SECRET, "10%\r50%\r100% fini", "", "a\x00b\x07c"])
j.add_secrets(["RELAYTOKEN-abcdef"])
j.output("fraim", ["jeton RELAYTOKEN-abcdef"])
j.emit("Bad Code", x=1)
j.emit("module.end", level="fatal", mod="x")
j.emit("module.end", mod="trivy", **{"Bad-Key": 1, "status": "ok", "list": ["a", SECRET]})
j.output("trivy", ["x" * 5000])
j.close()
raw = open(os.path.join(d, activity.FILE), "rb").read()
lines = [json.loads(l) for l in raw.decode().splitlines()]
check("journal : une ligne JSON par étape, terminée par un saut de ligne", raw.endswith(b"\n") and all(isinstance(l, dict) for l in lines))
check("journal : numéros croissants sans trou", [l["seq"] for l in lines] == list(range(1, len(lines) + 1)))
check("journal : horodatage à la milliseconde", all(len(l["ts"]) == 24 and l["ts"].endswith("Z") for l in lines))
check("journal : aucun secret, même dans un message ou une liste", SECRET.encode() not in raw and b"RELAYTOKEN-abcdef" not in raw)
check("journal : secret ajouté en cours de route masqué", any(l.get("text") == "jeton ***" for l in lines))
outs = [l["text"] for l in lines if l["ev"] == "out"]
check("journal : séquences ANSI retirées", outs[0] == "rouge ***")
check("journal : barre de progression réduite à son dernier état", outs[1] == "100% fini")
check("journal : ligne vide ignorée, caractères de contrôle retirés", "abc" in outs and "" not in outs)
check("journal : code d'étape ou niveau hostile refusé", not any(l["ev"] in ("Bad Code",) or l["lvl"] == "fatal" for l in lines))
end = [l for l in lines if l["ev"] == "module.end"][0]
check("journal : clé de données hostile écartée", "Bad-Key" not in end.get("data", {}) and end["data"]["status"] == "ok")
check("journal : ligne de sortie bornée", max(len(t) for t in outs) <= activity.MAX_TEXT + 10)
# Taille bornée
d2 = tempfile.mkdtemp()
old = activity.MAX_BYTES, activity.RESERVE_BYTES
activity.MAX_BYTES, activity.RESERVE_BYTES = 3000, 1000
j2 = activity.Journal(d2)
for i in range(200):
    j2.output("m", ["ligne %d" % i])
j2.emit("module.end", mod="m", status="error", code="E_TOOL_EXIT")
j2.emit("job.end")
evs1 = [json.loads(l)["ev"] for l in open(os.path.join(d2, activity.FILE)).read().splitlines()]
check("journal : sorties coupées avant la réserve, fin du module et de la tâche gardées",
      evs1.count("journal.outputs_cut") == 1 and evs1[-2:] == ["module.end", "job.end"])
for i in range(200):
    j2.emit("module.end", level="error", mod="m", message="x" * 50)
j2.close()
activity.MAX_BYTES, activity.RESERVE_BYTES = old
data = open(os.path.join(d2, activity.FILE), "rb").read()
evs = [json.loads(l)["ev"] for l in data.decode().splitlines()]
seqs = [json.loads(l)["seq"] for l in data.decode().splitlines()]
check("journal : taille bornée, une seule ligne « tronqué », plus rien ensuite",
      len(data) <= 3300 and evs.count("journal.truncated") == 1 and evs[-1] == "journal.truncated")
check("journal : numéros sans trou malgré les lignes coupées", seqs == list(range(1, len(seqs) + 1)))
# Lien symbolique à la place du fichier : jamais suivi
d3 = tempfile.mkdtemp()
os.symlink("/etc/passwd", os.path.join(d3, activity.FILE))
j3 = activity.Journal(d3)
j3.emit("job.start")
check("journal : lien symbolique refusé, analyse non interrompue", j3.fd is None)
check("journal absent : mêmes méthodes, rien d'écrit", activity.Null().emit("x") is None)
PYEOF

# --- 2. Lignes en réserve et run_logged ---------------------------------------------------------
py << 'PYEOF' | report
import os, sys, tempfile
sys.path.insert(0, sys.argv[1])
from scanoria import activity, fetch
def check(label, cond): print(("ok " if cond else "ko ") + label)
got = []
s = activity.LineSplitter(got.extend)
s.feed(b"ligne 1\njeton TOPSEC")
check("découpe : ligne en cours gardée en réserve", got == ["ligne 1"])
s.feed(b"RET fin\n")
check("découpe : ligne complétée publiée entière", got == ["ligne 1", "jeton TOPSECRET fin"])
s.feed(b"derniere", final=True)
check("découpe : dernière ligne rendue à la fin", got[-1] == "derniere")
got.clear()
s.feed(b"x" * 70000 + b"SECRET")
check("découpe : ligne sans fin publiée par morceaux, sa fin gardée en réserve",
      len(got) == 1 and "SECRET" not in got[0] and s.buf.endswith(b"SECRET"))
check("masquage : le secret le plus long d'abord", fetch.redact("abcdef", ["abc", "abcdef"]) == "***")
# run_logged sans podman (mode test) : aucun appel, retour normal
rc, out, to = fetch.run_logged(["run"], os.path.join(tempfile.mkdtemp(), "x.log"), 5, on_output=lambda l: None)
check("run_logged : sortie en direct optionnelle, sans podman en test", rc == 0 and to is False)
PYEOF

# --- 3. Attentes de l'ordonnancement ------------------------------------------------------------
py << 'PYEOF' | report
import sys, threading
sys.path.insert(0, sys.argv[1])
from scanoria import schedule
def check(label, cond): print(("ok " if cond else "ko ") + label)
b = schedule.Budget()
b.configure(1000, 4)
man = lambda mem: {"manifest": {"id": "x", "resources": {"min_ram_mb": mem, "min_cpu": 1}, "scan": {}}}
runnable = [({"id": "syft"}, man(600)), ({"id": "grype"}, man(600)), ({"id": "trivy"}, man(600))]
deps = {"syft": set(), "grype": {"syft"}, "trivy": set()}
order, waits = [], []
lock = threading.Lock()
def one(e, s):
    with lock:
        order.append(e["id"])
schedule.run_all("job", runnable, deps, one, budget=b, on_wait=lambda m, why, d: waits.append((m, why)))
check("ordonnancement : tous les modules lancés", sorted(order) == ["grype", "syft", "trivy"])
check("attente : dépendance signalée une fois", waits.count(("grype", "dependencies")) == 1)
check("attente : ressources signalées une fois au plus par module", all(waits.count((m, "resources")) <= 1 for m in ("syft", "grype", "trivy")))
check("attente : une notification qui lève ne bloque rien",
      schedule.run_all("job2", runnable, deps, one, budget=b, on_wait=lambda *a: 1 / 0) is None)
told = []
with b.hold("j3", 10, 1, on_wait=lambda u, t: told.append(u)):
    pass
check("récupération : aucune attente signalée quand la place est libre", told == [])
PYEOF

# --- 4. progress.json ---------------------------------------------------------------------------
py << 'PYEOF' | report
import json, os, sys, tempfile
sys.path.insert(0, sys.argv[1])
from scanoria import runner
def check(label, cond): print(("ok " if cond else "ko ") + label)
rdir = tempfile.mkdtemp()
runner.write_progress(rdir, [{"id": "gitleaks", "status": "ok"}, {"id": "trivy", "status": "ok"},
                             {"id": "fraim", "status": "ok", "finished_at": "2026-01-01T00:00:03Z", "reused_from": "k"},
                             {"id": "bandit", "status": "not-applicable"}],
                      {"trivy": {"started_at": "2026-01-01T00:00:01Z"}}, phase="source")
mods = {m["id"]: m for m in json.load(open(os.path.join(rdir, "progress.json")))["modules"]}
check("progress.json : module prévu (« ok » du plan) en attente, jamais Réussi", mods["gitleaks"]["status"] == "pending")
check("progress.json : module prévu lancé en cours", mods["trivy"]["status"] == "running")
check("progress.json : module fini, repris du cache, marqué", mods["fraim"]["status"] == "ok" and mods["fraim"].get("reused") is True)
check("progress.json : module non applicable gardé tel quel", mods["bandit"]["status"] == "not-applicable")
PYEOF

PASS=$(grep -c '^+' "$TMP/tally" || true)
FAIL=$(grep -c '^-' "$TMP/tally" || true)
echo
echo "b58 : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
