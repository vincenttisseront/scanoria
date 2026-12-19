<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai de poutine (piégé volontairement)

Pipelines inertes, jamais lancés :

- `.github/workflows/pr.yml` : déclencheur `pull_request_target`, titre de la PR
  injecté dans un script, job sur un runner auto-hébergé, droits par défaut ;
- `.gitlab-ci.yml` : entrée de composant développée par `expand_vars` dans un
  script ;
- `azure-pipelines.yml` : branche source injectée dans un script.
