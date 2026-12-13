-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.2.5 : une cible DAST retirée garde sa ligne (historique des analyses et de
-- l'audit), mais ne bloque plus son nom : le nom n'est unique que parmi les
-- cibles non retirées, pour pouvoir redéclarer une cible du même nom.
ALTER TABLE dast_targets DROP CONSTRAINT IF EXISTS dast_targets_name_key;
CREATE UNIQUE INDEX dast_targets_name_live ON dast_targets (name) WHERE state <> 'removed';
