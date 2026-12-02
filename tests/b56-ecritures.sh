#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b56 — chaque service n'écrit que dans ses chemins déclarés (docs/TESTING.md),
# sans root. Les batteries lancent les services hors de systemd : un chemin
# écrit sans ReadWritePaths= passe en test et échoue en EROFS sur l'appliance
# (1.0.7 : baux des bases, miroirs Git et cache du runner).
#   1. crochet d'audit (scanoria/writeaudit.py) : écritures relevées (open en
#      écriture, mkdir, rename, suppression relative à un dir_fd, chmod),
#      lectures ignorées, chemin ramené à l'appliance, jamais actif hors du
#      mode test ;
#   2. cohérence statique unités ↔ tmpfiles.d (write_paths.py static), dont
#      les services Node que le relevé ne suit pas ; mutation : retirer
#      /var/lib/scanoria/images de la console est détecté ;
#   3. relevé réel : b27-execution sous le crochet, comparé aux unités ; puis
#      aux unités de la 1.0.6 (sans feeds, git-mirrors ni scan-cache) : les
#      trois arborescences sont signalées, comme sur l'appliance.
# run-batteries.sh active aussi le relevé pour toutes les batteries et le
# compare aux unités à la fin.
# Dépendances : bash, python3.

# shellcheck disable=SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RF="$ROOT/src/rootfs"
UNITS="$RF/usr/lib/systemd/system"
TMPF="$RF/usr/lib/tmpfiles.d/scanoria.conf"
WP="$ROOT/tests/lib/write_paths.py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
command -v python3 > /dev/null || { echo "outil manquant : python3" >&2; exit 2; }

# --- 1. Crochet d'audit -----------------------------------------------------------------------
T="$TMP/root"
mkdir -p "$T/var/lib/scanoria/scans" "$T/run/scanoria"
echo lu > "$T/var/lib/scanoria/lu.txt"
LOG="$TMP/hook.jsonl"
out=$(cd "$T" && SCANORIA_TEST_ROOT="$T" python3 -I -B -c '
import os, sys
sys.path.insert(0, sys.argv[1])
from scanoria import writeaudit
writeaudit.install("runner", sys.argv[2])
r = sys.argv[3]
open(r + "/var/lib/scanoria/lu.txt").read()                       # lecture : ignorée
open(r + "/var/lib/scanoria/scans/a.json", "w").write("{}")
os.mkdir(r + "/var/lib/scanoria/scans/d")
os.rename(r + "/var/lib/scanoria/scans/a.json", r + "/run/scanoria/b.json")
fd = os.open(r + "/var/lib/scanoria/scans", os.O_RDONLY)
open(r + "/var/lib/scanoria/scans/c", "w").close()
os.unlink("c", dir_fd=fd)                                          # relatif à un dir_fd
os.close(fd)
os.chmod("var/lib/scanoria/scans/d", 0o700)                        # relatif au répertoire courant
fd = os.open(r + "/run/scanoria/e", os.O_WRONLY | os.O_CREAT, 0o600); os.close(fd)
open(r + "/test-commands.log", "a").write("x")                     # journal du mode test : ignoré
open("/dev/null", "w").write("x")
print("fin")' "$RF/usr/lib/scanoria/py" "$LOG" "$T")
expect "crochet : la commande testée continue normalement" "$out" fin
got=$(python3 -c '
import json, sys
print(" ".join("%s:%s%s" % (r["op"], r["path"], "!" if r.get("outside") else "") for r in map(json.loads, open(sys.argv[1]))))' "$LOG")
expect "crochet : écritures relevées, chemins ramenés à l'appliance" "$got" \
	"open:/var/lib/scanoria/scans/a.json os.mkdir:/var/lib/scanoria/scans/d os.rename:/var/lib/scanoria/scans/a.json os.rename:/run/scanoria/b.json open:/var/lib/scanoria/scans/c os.remove:/var/lib/scanoria/scans/c os.chmod:/var/lib/scanoria/scans/d open:/run/scanoria/e open:/dev/null!"
[[ "$got" != *lu.txt* ]] && ok "crochet : lecture non relevée" || ko "crochet : lecture relevée"
[[ "$got" != *test-commands* ]] && ok "crochet : journal du mode test non relevé" || ko "crochet : journal du mode test relevé"
# Hors du mode test (SCANORIA_TEST_ROOT absent), run.py n'installe rien.
grep -q 'os.environ.get("SCANORIA_TEST_ROOT") and os.environ.get("SCANORIA_TEST_WRITE_LOG")' "$RF/usr/lib/scanoria/py/run.py" \
	&& ok "run.py : crochet conditionné au mode test" || ko "run.py : condition du crochet absente"

# --- 2. Cohérence statique unités ↔ tmpfiles.d ------------------------------------------------
if out=$(python3 "$WP" static --units "$UNITS" --tmpfiles "$TMPF" 2>&1); then
	ok "unités et tmpfiles.d cohérents"
else
	ko "unités et tmpfiles.d : $out"
fi
mutate() { # nom sed_expr : copie des unités avec une mutation
	rm -rf "${TMP:?}/$1"
	cp -r "$UNITS" "$TMP/$1"
	sed -i "$2" "$TMP/$1/$3"
}
mutate no-images '/^ReadWritePaths=\/var\/lib\/scanoria\/images$/d' scanoria-console.service
out=$(python3 "$WP" static --units "$TMP/no-images" --tmpfiles "$TMPF" 2>&1) && rc=0 || rc=$?
[[ $rc -eq 1 && "$out" == *"/var/lib/scanoria/images"* ]] \
	&& ok "mutation : images de registre fermées à la console → détecté" || ko "mutation images non détectée ($out)"
mutate dead-rw 's|^ReadWritePaths=/var/lib/scanoria/pins$|ReadWritePaths=/var/lib/scanoria/pins /var/lib/scanoria/catalog|' scanoria-console.service
out=$(python3 "$WP" static --units "$TMP/dead-rw" --tmpfiles "$TMPF" 2>&1) && rc=0 || rc=$?
[[ $rc -eq 1 && "$out" == *"/var/lib/scanoria/catalog"* ]] \
	&& ok "mutation : ReadWritePaths où la console ne peut pas écrire → détecté" || ko "mutation ReadWritePaths mort non détectée ($out)"
mutate root-missing 's|^ReadWritePaths=/var/lib/scanoria/scan-cache$|ReadWritePaths=/var/lib/scanoria/inexistant|' scanoria-runner.service
out=$(python3 "$WP" static --units "$TMP/root-missing" --tmpfiles "$TMPF" 2>&1) && rc=0 || rc=$?
[[ $rc -eq 1 && "$out" == *"/var/lib/scanoria/inexistant"* ]] \
	&& ok "mutation : ReadWritePaths root sans répertoire → détecté" || ko "mutation répertoire absent non détectée ($out)"

# --- 3. Relevé réel du runner -----------------------------------------------------------------
LOG="$TMP/b27.jsonl"
if SCANORIA_TEST_WRITE_LOG="$LOG" bash "$ROOT/tests/b27-execution.sh" > "$TMP/b27.out" 2>&1; then
	ok "b27-execution sous le crochet : réussie"
else
	ko "b27-execution sous le crochet : échec"
	tail -n 20 "$TMP/b27.out"
fi
n=$(grep -c '"cmd": "runner"' "$LOG" 2> /dev/null || true)
[[ "${n:-0}" -gt 100 ]] && ok "runner : $n écritures relevées" || ko "runner : écritures non relevées (${n:-0})"
if out=$(python3 "$WP" check --units "$UNITS" --tmpfiles "$TMPF" --log "$LOG" 2>&1); then
	ok "runner : aucune écriture hors des chemins déclarés"
else
	ko "runner : $out"
fi
# Unités de la 1.0.6 : l'erreur EROFS de l'appliance aurait été vue en CI.
mutate v106 '/^ReadWritePaths=\/var\/lib\/scanoria\/\(feeds\|git-mirrors\|scan-cache\)$/d' scanoria-runner.service
out=$(python3 "$WP" check --units "$TMP/v106" --tmpfiles "$TMPF" --log "$LOG" 2>&1) && rc=0 || rc=$?
expect "unités 1.0.6 : écart signalé" "$rc" 1
for d in feeds git-mirrors scan-cache; do
	[[ "$out" == *"scanoria-runner.service : /var/lib/scanoria/$d "* ]] \
		&& ok "unités 1.0.6 : /var/lib/scanoria/$d signalé" || ko "unités 1.0.6 : /var/lib/scanoria/$d non signalé"
done
# Un mkdir d'un répertoire de tmpfiles.d (déjà présent sur l'appliance) n'est pas une écriture.
printf '{"cmd": "runner", "op": "os.mkdir", "path": "/var/lib/scanoria"}\n{"cmd": "helper", "op": "open", "path": "/etc/scanoria/x"}\n' > "$TMP/mk.jsonl"
python3 "$WP" check --units "$UNITS" --tmpfiles "$TMPF" --log "$TMP/mk.jsonl" > /dev/null \
	&& ok "mkdir d'un répertoire de tmpfiles.d et unité non stricte : acceptés" || ko "faux écart sur mkdir ou unité non stricte"

echo
echo "b56 : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
