#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# Lance les batteries shell tests/bNN-*.sh « sans root » (les fichiers
# *-live.sh, réservés à une machine de test root, sont exclus), chacune dans
# son propre processus bash, et échoue si l'une échoue.
# Usage : run-batteries.sh [MOTIF]   (défaut : b[0-9][0-9]-*.sh)
# Exemple : run-batteries.sh 'b2[0-9]-*.sh'
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
pattern=${1:-'b[0-9][0-9]-*.sh'}

if [[ "$(id -u)" -eq 0 ]]; then
	echo "run-batteries: refusé en root (batteries sans root)" >&2
	exit 1
fi

# Relevé des écritures des commandes Python en mode test (scanoria/writeaudit.py),
# comparé aux unités systemd à la fin (b56, docs/TESTING.md) : une écriture hors
# des ReadWritePaths d'une unité en ProtectSystem=strict échoue en EROFS sur
# l'appliance, jamais hors de systemd.
writes=$(mktemp)
trap 'rm -f "$writes"' EXIT
export SCANORIA_TEST_WRITE_LOG="$writes"

shopt -s nullglob
# Le motif est volontairement développé par le shell.
# shellcheck disable=SC2206
scripts=("$root"/tests/$pattern)
failed=()
ran=0
for s in "${scripts[@]}"; do
	case "$s" in *-live.sh) continue ;; esac
	name=$(basename "$s")
	ran=$((ran + 1))
	echo "::group::$name"
	start=$SECONDS
	if bash "$s"; then
		echo "run-batteries: $name OK ($((SECONDS - start)) s)"
	else
		rc=$?
		echo "run-batteries: $name ÉCHEC (code $rc)"
		failed+=("$name")
	fi
	echo "::endgroup::"
done

if [[ "$ran" -eq 0 ]]; then
	echo "run-batteries: aucune batterie pour le motif $pattern"
	exit 0
fi
echo "::group::écritures relevées et unités systemd"
if ! python3 "$root/tests/lib/write_paths.py" check --units "$root/src/rootfs/usr/lib/systemd/system" \
	--tmpfiles "$root/src/rootfs/usr/lib/tmpfiles.d/scanoria.conf" --log "$writes"; then
	failed+=("écritures hors des chemins déclarés")
fi
python3 "$root/tests/lib/write_paths.py" summary --units "$root/src/rootfs/usr/lib/systemd/system" --log "$writes" | head -n 60
echo "::endgroup::"

if [[ ${#failed[@]} -gt 0 ]]; then
	echo "::error::batteries en échec : ${failed[*]}"
	exit 1
fi
echo "run-batteries: $ran batteries OK"
