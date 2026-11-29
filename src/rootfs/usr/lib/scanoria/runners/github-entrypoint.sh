#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# Point d'entrée du runner GitHub Actions (module github-runner, § 8), monté
# en lecture seule dans le conteneur par scanoria-helper (register-runner).
# À chaque démarrage, donc avant chaque job (runner éphémère) :
#   1. la visibilité de la portée est relue par l'API : un dépôt public, ou une
#      organisation qui contient un dépôt public, arrête tout (sortie 3) ;
#   2. un jeton d'enregistrement neuf est demandé avec le jeton du runner
#      (/scanoria/token, 0600) ;
#   3. config.sh --ephemeral puis run.sh : un seul job, puis le conteneur
#      s'arrête et systemd en recrée un neuf.
# Le jeton n'est jamais écrit dans le journal ni passé dans une URL.
set -euo pipefail

API=${SCANORIA_API:?}
WEB=${SCANORIA_WEB:?}
SCOPE=${SCANORIA_SCOPE:?}
LABELS=${SCANORIA_LABELS:-scanoria}
NAME=${SCANORIA_NAME:-scanoria}
[[ "$SCOPE" =~ ^[A-Za-z0-9._-]{1,100}(/[A-Za-z0-9._-]{1,100})?$ ]] || { echo "scanoria: invalid scope" >&2; exit 2; }
[[ "$LABELS" =~ ^[a-z0-9][a-z0-9_.,-]{0,1300}$ ]] || { echo "scanoria: invalid labels" >&2; exit 2; }

api() { # api MÉTHODE CHEMIN : corps JSON sur la sortie standard
	curl -fsS --proto '=https' --max-time 30 -X "$1" \
		-H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
		-H @<(printf 'Authorization: Bearer %s\n' "$(cat /scanoria/token)") "$API$2"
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

cd /home/runner 2> /dev/null || cd /actions-runner 2> /dev/null || true
./config.sh --unattended --ephemeral --replace --disableupdate \
	--url "$WEB/$SCOPE" --name "$NAME-$(date +%s)" --labels "$LABELS" --no-default-labels \
	--token "$reg" > /dev/null
unset reg
exec ./run.sh
