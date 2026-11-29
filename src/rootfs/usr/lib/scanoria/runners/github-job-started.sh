#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# Crochet ACTIONS_RUNNER_HOOK_JOB_STARTED du runner GitHub (module
# github-runner, § 8) : lancé par le runner avant les étapes de chaque job.
# Dépôts privés seulement : le job est refusé (sortie 1, job en échec) si son
# dépôt est public, même devenu public après le démarrage du runner.
#   - l'API sans authentification répond 200 pour un dépôt public, jamais pour
#     un dépôt privé ;
#   - l'événement du job (GITHUB_EVENT_PATH, écrit par le runner) doit déclarer
#     « private: true » et aucun dépôt « private: false » (fourche publique).
# Toute réponse inattendue refuse le job (échec fermé).
set -uo pipefail

API=${SCANORIA_API:-https://api.github.com}
REPO=${GITHUB_REPOSITORY:-}
refuse() { echo "scanoria: $1: job refused (private repositories only)" >&2; exit 1; }
[[ "$REPO" =~ ^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$ ]] || refuse "unknown repository"
event=${GITHUB_EVENT_PATH:-}
[[ -n "$event" && -f "$event" ]] || refuse "no job event"
grep -Eq '"private"[[:space:]]*:[[:space:]]*true' "$event" || refuse "$REPO is not declared private"
grep -Eq '"private"[[:space:]]*:[[:space:]]*false' "$event" && refuse "the job involves a public repository"
code=$(curl -sS -o /dev/null -w '%{http_code}' --proto '=https' --max-time 20 \
	-H "Accept: application/vnd.github+json" "$API/repos/$REPO" 2> /dev/null) || code=000
case "$code" in
	404|401|403) exit 0 ;;
	200) refuse "$REPO is public" ;;
	*) refuse "visibility of $REPO unreadable ($code)" ;;
esac
