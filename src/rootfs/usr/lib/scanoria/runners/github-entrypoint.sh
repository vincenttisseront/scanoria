#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# Point d'entrée du runner GitHub Actions (module github-runner, § 8), monté
# en lecture seule dans le conteneur par scanoria-helper (register-runner).
# La visibilité a déjà été relue et le jeton d'enregistrement obtenu sur l'hôte
# (github-prestart.sh) : le conteneur ne reçoit que ce jeton éphémère, jamais
# le jeton du runner. Il est retiré de l'environnement avant run.sh, donc
# avant tout job. config.sh --ephemeral : un seul job, puis le conteneur
# s'arrête et systemd en recrée un neuf. Chaque job repasse par le crochet
# job-started.sh, qui refuse un dépôt public.
set -euo pipefail

WEB=${SCANORIA_WEB:?}
SCOPE=${SCANORIA_SCOPE:?}
LABELS=${SCANORIA_LABELS:-scanoria}
NAME=${SCANORIA_NAME:-scanoria}
reg=${SCANORIA_REG_TOKEN:-}
unset SCANORIA_REG_TOKEN
[[ "$SCOPE" =~ ^[A-Za-z0-9._-]{1,100}(/[A-Za-z0-9._-]{1,100})?$ ]] || { echo "scanoria: invalid scope" >&2; exit 2; }
[[ "$LABELS" =~ ^[a-z0-9][a-z0-9_.,-]{0,1300}$ ]] || { echo "scanoria: invalid labels" >&2; exit 2; }
[[ "$reg" =~ ^[A-Za-z0-9_.-]{1,255}$ ]] || { echo "scanoria: no registration token" >&2; exit 4; }

cd /home/runner 2> /dev/null || cd /actions-runner 2> /dev/null || true
./config.sh --unattended --ephemeral --replace --disableupdate \
	--url "$WEB/$SCOPE" --name "$NAME-$(date +%s)" --labels "$LABELS" --no-default-labels \
	--token "$reg" > /dev/null
unset reg
export ACTIONS_RUNNER_HOOK_JOB_STARTED=/scanoria/job-started.sh
exec ./run.sh
