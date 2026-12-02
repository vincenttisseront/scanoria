#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b57 — dépôts témoins de référence (tests/temoins/, docs/TESTING.md), sans
# root ni conteneur :
#   1. attendus.yaml cohérents : chaque module éprouvé et applicable (V6) à un
#      témoin a ses attentes, aucune attente pour un module non applicable ;
#   2. mutations : module applicable retiré, attente vide, fichier sans suffixe
#      .temoin → détectés ;
#   3. matérialisation : suffixes retirés, secrets tirés au hasard (jamais deux
#      fois la même valeur, jamais un marqueur restant), dépôt Git créé.
# L'analyse réelle par chaque module est b57-live.sh (job CI temoins-live).
# Dépendances : bash, python3 (yaml), git.

# shellcheck disable=SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T="$ROOT/tests/lib/temoins.py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
for t in python3 git; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

# --- 1. Attendus ------------------------------------------------------------------------------
if out=$(python3 "$T" check-spec 2>&1); then ok "$out"; else ko "attendus : $out"; fi
for name in python node go iac; do
	n=$(python3 "$T" plan "$name" | wc -l)
	[[ "$n" -ge 8 ]] && ok "témoin $name : $n modules applicables" || ko "témoin $name : $n modules applicables seulement"
done

# --- 2. Mutations (copie de l'arbre des témoins) ----------------------------------------------
mutant() { # nom : copie du dépôt réduite à ce que temoins.py lit
	rm -rf "${TMP:?}/$1"
	mkdir -p "$TMP/$1/tests/lib"
	cp -R "$ROOT/tests/temoins" "$TMP/$1/tests/"
	cp "$T" "$ROOT/tests/lib/modcheck.py" "$TMP/$1/tests/lib/"
	ln -s "$ROOT/modules" "$TMP/$1/modules"
	ln -s "$ROOT/src" "$TMP/$1/src"
}
expect_ko() { # libellé mutant motif
	local out rc=0
	out=$(python3 "$TMP/$2/tests/lib/temoins.py" check-spec 2>&1) || rc=$?
	[[ $rc -eq 1 && "$out" == *"$3"* ]] && ok "mutation : $1 → détecté" || ko "mutation : $1 non détectée ($out)"
}
mutant m1
sed -i '/^  bandit:/,/^  opengrep:/{/^  opengrep:/!d}' "$TMP/m1/tests/temoins/python/attendus.yaml"
expect_ko "module applicable sans attentes" m1 "python : module applicable bandit sans attentes"
mutant m2
sed -i 's/^  hadolint:$/  hadolint: { empty: true }\n  hadolint-old:/' "$TMP/m2/tests/temoins/iac/attendus.yaml"
expect_ko "« empty » sans motif" m2 "iac/hadolint : « empty » exige un motif"
mutant m3
cp "$ROOT/tests/temoins/go/go.mod.temoin" "$TMP/m3/tests/temoins/go/go.mod"
expect_ko "fichier sans suffixe .temoin" m3 "go/go.mod : fichier sans suffixe"
mutant m4
printf '  bandit: { empty: true, reason: "x" }\n' >> "$TMP/m4/tests/temoins/go/attendus.yaml"
expect_ko "attente pour un module non applicable" m4 "go : attentes pour bandit, non applicable"

# --- 3. Matérialisation -----------------------------------------------------------------------
python3 "$T" materialize python "$TMP/p1"
python3 "$T" materialize python "$TMP/p2"
[[ -f "$TMP/p1/requirements.txt" && -f "$TMP/p1/app/main.py" && -z "$(find "$TMP/p1" -name '*.temoin')" ]] \
	&& ok "matérialisation : suffixes retirés" || ko "matérialisation : suffixes restants"
! grep -rq '@@SECRET' "$TMP/p1" --exclude-dir=.git && ok "matérialisation : aucun marqueur restant" || ko "matérialisation : marqueur restant"
k1=$(sed -n 's/^AWS_ACCESS_KEY_ID = "\(.*\)"$/\1/p' "$TMP/p1/config/settings.py")
k2=$(sed -n 's/^AWS_ACCESS_KEY_ID = "\(.*\)"$/\1/p' "$TMP/p2/config/settings.py")
# Graine fixe : mêmes faux secrets à chaque essai, pour un résultat de gitleaks stable.
[[ "$k1" =~ ^AKIA[A-Z2-7]{16}$ && "$k1" == "$k2" ]] && ok "matérialisation : secret factice déterministe" || ko "matérialisation : secret ($k1 / $k2)"
g1=$(sed -n 's/^api_key = "\(.*\)"$/\1/p' "$TMP/p1/config/settings.py")
[[ "$g1" =~ ^[0-9QXZJKVqxzjkv]{40}$ ]] && ok "matérialisation : secret générique sans voyelle (liste d'exclusion de gitleaks)" || ko "matérialisation : secret générique ($g1)"
[[ "$(git -C "$TMP/p1" rev-list --count HEAD)" == 1 ]] && ok "matérialisation : dépôt Git d'un commit" || ko "matérialisation : dépôt Git absent"
[[ -x "$TMP/p1/scripts/deploy.sh" ]] && ok "matérialisation : script exécutable" || ko "matérialisation : script non exécutable"
# Aucune infrastructure réelle : seuls exemple.test et des sites publics de paquets.
bad=$(grep -rhoE 'https?://[A-Za-z0-9.-]+' "$ROOT/tests/temoins" | grep -vE '://(exemple\.test|registry\.npmjs\.org)$' | sort -u || true)
[[ -z "$bad" ]] && ok "témoins : aucun hôte réel" || ko "témoins : hôtes $bad"

echo
echo "b57 : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
