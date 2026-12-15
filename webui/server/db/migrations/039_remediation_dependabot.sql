-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- H8 : une PR Dependabot déjà ouverte sur le dépôt, qui monte une dépendance
-- vulnérable au moins jusqu'à la version corrigée, est rattachée comme
-- remédiation de source « dependabot » au lieu d'ouvrir une PR Renovate en
-- double. L'appliance ne l'a pas ouverte : elle ne la commente pas (I13) et
-- ne notifie pas son ouverture ; elle suit seulement son état.
ALTER TABLE remediations DROP CONSTRAINT remediations_source_check;
ALTER TABLE remediations ADD CONSTRAINT remediations_source_check CHECK (source IN ('renovate', 'ai-fix', 'dependabot'));
ALTER TABLE remediations ADD CONSTRAINT remediation_dependabot_pr
    CHECK (source <> 'dependabot' OR (package IS NOT NULL AND pr_external_id IS NOT NULL AND branch IS NOT NULL));
