#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b57-live — chaque module éprouvé sur chaque dépôt témoin (tests/temoins/,
# docs/TESTING.md), en vrai conteneur Podman confiné comme b10-live
# (--network=none, --read-only, /src en lecture seule, 65534, limites) :
# sortie SARIF présente, puis résultats comparés à attendus.yaml. Un problème
# connu qui n'est plus trouvé après une montée de version d'un module, ou un
# module « empty » qui se met à trouver, est une régression.
# Seuls les modules applicables à un témoin (V6) y tournent. Le relevé de
# chaque module (« règle nombre ») est affiché pour écrire les attendus.
# Lancé par le job CI « temoins-live » (podman rootless du runner).
# Usage : b57-live.sh [TÉMOIN…]   (défaut : tous)
# Dépendances : podman, curl, git, python3, python3-yaml, jq.

# shellcheck disable=SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
MC="$ROOT/tests/lib/modcheck.py"
T="$ROOT/tests/lib/temoins.py"
WORK=$(mktemp -d)
# Nettoyage sans effet sur le verdict : sous set -e, un chmod qui échoue sur un
# fichier laissé par un conteneur rendait le code de sortie 1 malgré 0 échec.
trap 'chmod -R u+rwX "$WORK" 2> /dev/null || true; rm -rf "$WORK" 2> /dev/null || podman unshare rm -rf "$WORK" 2> /dev/null || true' EXIT
for t in podman curl git python3 jq timeout; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
yq() { python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$1"; }

names=("$@")
[[ ${#names[@]} -gt 0 ]] || names=(python node go iac)

# Bases téléchargées par le code de l'appliance (feeds.py), comme b10-live.
FEEDROOT="$WORK/root"
mkdir -p "$FEEDROOT/var/lib/scanoria" "$WORK/bin"
ln -s "$(command -v curl)" "$WORK/bin/curl"
prepare_feed() { # id
	[[ -e "$FEEDROOT/var/lib/scanoria/feeds/$1" ]] && return 0
	yq "$ROOT/modules/$1/module.yaml" > "$WORK/feed-$1.json"
	SCANORIA_TEST_ROOT="$FEEDROOT" SCANORIA_TEST_BIN="$WORK/bin" \
		python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); from scanoria import feeds
print(feeds.refresh(json.load(open(sys.argv[2])), None, timeout=1500))' \
		"$ROOT/src/rootfs/usr/lib/scanoria/py" "$WORK/feed-$1.json"
	chmod -R a+rX "$FEEDROOT/var/lib/scanoria/feeds"
}
declare -A pulled=()

for name in "${names[@]}"; do
	src="$WORK/src-$name"
	python3 "$T" materialize "$name" "$src"
	chmod -R a+rX,go-w "$src"
	mapfile -t mods < <(python3 "$T" plan "$name")
	echo "témoin $name : ${mods[*]}"
	for id in "${mods[@]}"; do
		m="$ROOT/modules/$id/module.yaml"
		yq "$m" > "$WORK/$id.json"
		echo "::group::$name / $id"
		for feed in $(jq -r '.requires.feeds[]' "$WORK/$id.json"); do prepare_feed "$feed"; done
		if [[ -z "${pulled[$id]:-}" ]]; then
			podman pull -q "$(jq -r .image "$WORK/$id.json")" > /dev/null
			pulled[$id]=1
		fi
		out="$WORK/out-$name-$id"
		mkdir -p "$out"
		chmod 0777 "$out"
		python3 "$MC" podman "$m" "$src" "$out" "$FEEDROOT/var/lib/scanoria/feeds" > "$WORK/args" \
			|| { ko "$name/$id : arguments podman non générés"; echo "::endgroup::"; continue; }
		mapfile -d '' args < "$WORK/args"
		cname="b57-$name-$id-$$"
		args=("${args[0]}" "--name=$cname" "${args[@]:1}")
		rc=0
		timeout "$(jq -r .scan.timeout_s "$WORK/$id.json")" podman "${args[@]}" > "$WORK/log" 2>&1 || rc=$?
		podman rm -f "$cname" > /dev/null 2>&1 || true
		if ! jq -e --argjson rc "$rc" '(.scan.exit_codes_ok // [0]) | index($rc) != null' "$WORK/$id.json" > /dev/null; then
			tail -n 30 "$WORK/log"
			ko "$name/$id : code de sortie $rc hors de scan.exit_codes_ok"
			echo "::endgroup::"
			continue
		fi
		sarif="$out/$(basename "$(jq -r .outputs.sarif.path "$WORK/$id.json")")"
		if [[ ! -s "$sarif" ]]; then
			tail -n 30 "$WORK/log"
			ko "$name/$id : sortie SARIF absente ou vide"
			echo "::endgroup::"
			continue
		fi
		echo "relevé $name/$id :"
		python3 "$T" observed "$sarif" | sed 's/^/    /'
		if python3 "$T" compare "$name" "$id" "$sarif"; then ok "$name/$id : résultats attendus"
		else ko "$name/$id : régression ou attendus à revoir"; fi
		# Aucune valeur de secret dans la sortie (CLAUDE.md § 6.3).
		leaked=0
		while IFS= read -r secret; do
			[[ ${#secret} -ge 16 ]] && grep -qF -- "$secret" "$sarif" && leaked=1
		done < <(grep -rhoE '"(AKIA[A-Z0-9]{16}|[A-Za-z0-9]{40})"' "$src" --exclude-dir=.git | tr -d '"')
		[[ "$leaked" -eq 0 ]] && ok "$name/$id : aucune valeur de secret dans la sortie" || ko "$name/$id : valeur de secret dans la sortie"
		echo "::endgroup::"
	done
done

printf '\nb57-live : %d réussis, %d échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
