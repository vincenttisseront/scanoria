-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- Demande du chantier A (0.10, DAST) à l'intégrateur : migration 024.
-- Profil intégré « dast » (CLAUDE.md § 5.2) : ZAP et Nuclei sur une cible
-- autorisée seulement. Il ne résout que la catégorie dast ; une analyse sans
-- cible autorisée n'en lance aucun module (couverture « non applicable »).
-- Utilisé par POST /api/dast/targets/:id/scans (déclencheur « dast »).
INSERT INTO profiles (slug, builtin, categories)
VALUES ('dast', true, '{dast}')
ON CONFLICT (slug) DO NOTHING;
