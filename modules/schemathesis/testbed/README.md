<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai de schemathesis

`site/openapi.json` promet une propriété `version` que `api/etat.json` ne rend
pas, et déclare protégée l'adresse `api/comptes.json`, servie à tous. L'écriture
`POST /api/comptes.json` ne doit jamais être appelée. Données fictives.
