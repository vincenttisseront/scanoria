#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# Avant chaque démarrage du runner GitHub Actions (module github-runner, § 8),
# donc avant chaque job (runner éphémère) : ExecStartPre de l'unité, exécuté
# sur l'hôte par l'utilisateur dédié de l'enregistrement, HORS du conteneur.
#   1. la visibilité de la portée est relue par l'API : un dépôt public, ou une
#      organisation qui contient un dépôt public, arrête tout (sortie 3) ;
#   2. un jeton d'enregistrement neuf est demandé avec le jeton du runner
#      ($SCANORIA_TOKEN_FILE, 0600, jamais monté dans le conteneur) ;
#   3. il est déposé dans $SCANORIA_RUN_DIR/registration.env (0600), lu par
#      podman à la création du conteneur puis supprimé par ExecStartPost.
# Le jeton du runner ne quitte jamais l'hôte : le code des jobs ne peut pas le
# lire. Les noms sont résolus vers les adresses épinglées (SCANORIA_RESOLVE),
# seules joignables par cet utilisateur (nftables, meta skuid).
set -euo pipefail
umask 077

API=${SCANORIA_API:?}
SCOPE=${SCANORIA_SCOPE:?}
TOKEN_FILE=${SCANORIA_TOKEN_FILE:?}
RUN_DIR=${SCANORIA_RUN_DIR:?}
RESOLVE=${SCANORIA_RESOLVE:-}
[[ "$SCOPE" =~ ^[A-Za-z0-9._-]{1,100}(/[A-Za-z0-9._-]{1,100})?$ ]] || { echo "scanoria: invalid scope" >&2; exit 2; }
api_re='^https://[][A-Za-z0-9.:/-]{1,300}$'
[[ "$API" =~ $api_re ]] || { echo "scanoria: invalid API address" >&2; exit 2; }

resolve=()
pin_re='^[a-z0-9.-]{1,253}:[0-9]{1,5}:[][0-9a-f.:,]{2,2000}$'
if [[ -n "$RESOLVE" ]]; then
	IFS=' ' read -r -a entries <<< "$RESOLVE"
	for e in "${entries[@]}"; do
		[[ "$e" =~ $pin_re ]] || { echo "scanoria: invalid pinned address" >&2; exit 2; }
		resolve+=(--resolve "$e")
	done
fi

api() { # api MÉTHODE CHEMIN : corps JSON sur la sortie standard
	curl -fsS --proto '=https' --max-time 30 "${resolve[@]}" -X "$1" \
		-H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
		-H @<(printf 'Authorization: Bearer %s\n' "$(cat "$TOKEN_FILE")") "$API$2"
}

if [[ "$SCOPE" == */* ]]; then
	body=$(api GET "/repos/$SCOPE")
	if ! grep -Eq '"private"[[:space:]]*:[[:space:]]*true' <<< "$body"; then
		echo "scanoria: $SCOPE is not a private repository: runner refused" >&2
		exit 3
	fi
	path="/repos/$SCOPE/actions/runners/registration-token"
else
	body=$(api GET "/orgs/$SCOPE/repos?type=public&per_page=1")
	if [[ "$(tr -d '[:space:]' <<< "$body")" != "[]" ]]; then
		echo "scanoria: organisation $SCOPE has a public repository: runner refused" >&2
		exit 3
	fi
	path="/orgs/$SCOPE/actions/runners/registration-token"
fi
reg=$(api POST "$path" | grep -Eo '"token"[[:space:]]*:[[:space:]]*"[A-Za-z0-9_.-]+"' | sed -E 's/.*"([A-Za-z0-9_.-]+)"$/\1/')
[[ -n "$reg" ]] || { echo "scanoria: no registration token" >&2; exit 4; }
mkdir -p "$RUN_DIR"
printf 'SCANORIA_REG_TOKEN=%s\n' "$reg" > "$RUN_DIR/registration.env.tmp"
mv -f "$RUN_DIR/registration.env.tmp" "$RUN_DIR/registration.env"
