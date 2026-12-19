<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai de cicd-check (piégé volontairement)

Fichiers inertes, jamais appliqués ni lancés :

- `infra/trust.json` : politique de confiance AWS qui admet `repo:exemple/*` ;
- `infra/oidc.tf` : rôle AWS sans condition de sujet, sujet qui admet toute
  branche, et fournisseur d'identité GCP sans `attribute_condition` ;
- `src/acces.js` : contrôle bidirectionnel (« Trojan Source ») ;
- `.cursor/rules/style.mdc` : instruction cachée en caractères d'étiquette
  Unicode ;
- `AGENTS.md` : espace sans chasse.
