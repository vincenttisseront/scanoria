-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.4.9 : résultat annoté dans le code (« nosemgrep », « checkov:skip »…), lu
-- dans result.suppressions du SARIF de l'outil. Posé par les seules analyses de
-- la branche par défaut (code fusionné) ; sert à la vue « À corriger », jamais
-- au verdict : une annotation n'approuve rien (J15).
ALTER TABLE findings ADD COLUMN suppressed boolean NOT NULL DEFAULT false;
