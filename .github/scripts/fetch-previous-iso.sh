#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# Télécharge l'ISO de la dernière version publiée avant X.Y.Z (pré-versions
# comprises), vérifiée comme l'appliance (verify-release-assets.sh --iso,
# signature Ed25519 de la clé épinglée), puis recollée :
#   fetch-previous-iso.sh X.Y.Z RÉPERTOIRE
# Écrit RÉPERTOIRE/scanoria-A.B.C-amd64.iso et affiche A.B.C. Dépôt public :
# adresses de téléchargement des releases, sans jeton ; la liste des releases
# passe par l'API (GH_TOKEN facultatif, limite de débit seulement).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
die() { echo "fetch-previous-iso: ERREUR : $*" >&2; exit 1; }
[[ $# -eq 2 ]] || die "usage : fetch-previous-iso.sh X.Y.Z RÉPERTOIRE"
current=$1 dir=$2
[[ "$current" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || die "version invalide : $current"
repo=${GITHUB_REPOSITORY:-vincenttisseront/scanoria}
mkdir -p "$dir"

auth=()
[[ -n "${GH_TOKEN:-}" ]] && auth=(-H "Authorization: Bearer $GH_TOKEN")
curl -fsSL --proto '=https' --retry 3 "${auth[@]}" -H 'Accept: application/vnd.github+json' \
	"https://api.github.com/repos/$repo/releases?per_page=50" > "$dir/releases.json"
# Dernière version strictement antérieure qui porte une ISO découpée et signée.
prev=$(jq -r --arg cur "$current" '
	def v: ltrimstr("v") | split(".") | map(tonumber);
	[ .[] | select(.draft | not)
	  | select(.tag_name | test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))
	  | select((.tag_name | v) < ($cur | v))
	  | select([.assets[].name] | any(test("-amd64\\.iso\\.SHA256SUMS\\.sig$")))
	] | sort_by(.tag_name | v) | last | .tag_name // empty | ltrimstr("v")' "$dir/releases.json")
[[ -n "$prev" ]] || die "aucune version publiée avant $current avec une ISO"
echo "fetch-previous-iso: version précédente $prev" >&2
mapfile -t names < <(jq -r --arg t "v$prev" '.[] | select(.tag_name == $t) | .assets[].name
	| select(test("^(release\\.json|SHA256SUMS|SHA256SUMS\\.sig|scanoria-[0-9.]+-amd64\\.iso\\.(part[0-9]{2}|SHA256SUMS|SHA256SUMS\\.sig))$"))' "$dir/releases.json")
for n in "${names[@]}"; do
	curl -fsSL --proto '=https' --retry 3 -o "$dir/$n" "https://github.com/$repo/releases/download/v$prev/$n"
done
"$root/.github/scripts/verify-release-assets.sh" "$dir" "$prev" "$root/update-pubkey.pem" --iso --no-archive >&2
iso="scanoria-$prev-amd64.iso"
mapfile -t parts < <(find "$dir" -maxdepth 1 -type f -name "$iso.part[0-9][0-9]" -printf '%f\n' | LC_ALL=C sort)
(cd "$dir" && cat "${parts[@]}" > "$iso" && rm -f "${parts[@]}")
(cd "$dir" && grep "  $iso\$" "$iso.SHA256SUMS" | sha256sum --check --strict --quiet) || die "empreinte de $iso"
echo "$prev"
