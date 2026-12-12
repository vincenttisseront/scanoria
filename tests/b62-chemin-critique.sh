#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b62-chemin-critique — P1 (1.2), côté runner, sans root ni conteneur :
# scanoria.treeindex liste les fichiers ordinaires de la source (paths.txt)
# sans suivre de lien, sans .git ni node_modules, triée, bornée, en 0640, et
# n'échoue jamais. La lecture et le calcul côté console sont testés par vitest
# (tests/unit/critical-*.test.ts, tests/integration/critical.test.ts).
# Dépendances : bash, python3.

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root"
export SCANORIA_TEST_ROOT="$TMP/root"
FAIL=0
PASS=0

expect() { # libellé obtenu attendu
	if [[ "$2" == "$3" ]]; then PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"
	else FAIL=$((FAIL + 1)); printf 'FAIL %s\n     obtenu  : %s\n     attendu : %s\n' "$1" "$2" "$3"; fi
}
command -v python3 > /dev/null || { echo "outil manquant : python3" >&2; exit 2; }

# capture(src, rdir) ; affiche le nombre écrit, le mode, puis le contenu sur une ligne (« | » entre chemins).
capture() { # src
	local rdir="$TMP/out.$RANDOM"
	mkdir -p "$rdir"
	(cd "$TMP" && python3 -I -c 'import os, sys
sys.path.insert(0, sys.argv[1])
from scanoria import treeindex
n = treeindex.capture(sys.argv[2], sys.argv[3])
p = os.path.join(sys.argv[3], "paths.txt")
if os.path.exists(p):
    print(n, oct(os.stat(p).st_mode & 0o777), "|".join(open(p, encoding="utf-8").read().splitlines()))
else:
    print(n, "-", "-")' "$PYLIB" "$1" "$rdir")
}

S="$TMP/src"
mkdir -p "$S/app/auth" "$S/.github/workflows" "$S/.git/objects" "$S/node_modules/lib" "$S/vendor"
touch "$S/app/auth/login.py" "$S/.github/workflows/ci.yml" "$S/.git/HEAD" "$S/node_modules/lib/index.js" "$S/vendor/x.go" "$S/README.md"
ln -s /etc/passwd "$S/lien"
ln -s "$S/app" "$S/dossier-lien"
mkfifo "$S/tube"
printf 'x' > "$S/$(printf 'saut\nligne')"
expect "liste triée, sans lien, sans fichier spécial, sans .git ni node_modules ni saut de ligne, en 0640" \
	"$(capture "$S")" "4 0o640 .github/workflows/ci.yml|README.md|app/auth/login.py|vendor/x.go"

E="$TMP/vide"
mkdir -p "$E"
expect "source vide : fichier vide écrit" "$(capture "$E")" "0 0o640 "

L="$TMP/long"
mkdir -p "$L"
python3 -I -c 'import os, sys
for i in range(50010): open(os.path.join(sys.argv[1], "f%05d" % i), "w").close()' "$L"
expect "au plus 50 000 chemins" "$(capture "$L" | cut -d' ' -f1)" "50000"

expect "source absente : aucune exception, aucune liste écrite" "$(capture "$TMP/absent")" "0 - -"

printf '\n%d ok, %d échec(s)\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
