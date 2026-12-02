<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai d'actionlint (piégé volontairement)

Workflows inertes, jamais lancés. `.github/workflows/build.yml` : étiquette de runner inconnue, `${{ matrix.version }}` sans matrice, variable non citée dans un script `run`. `.forgejo/workflows/release.yml` : étiquette `docker`, clé `enable-openid-connect` et contexte `forge`, valides pour Forgejo, qui ne doivent produire aucun résultat.
