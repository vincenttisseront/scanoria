-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.5.1 (Q1) : chemin de la donnée d'un résultat de code, de l'entrée au puits.
-- Liste d'étapes { kind, path, line, snippet }, extraits masqués ; null sans chemin.
ALTER TABLE findings ADD COLUMN data_flow jsonb CHECK (data_flow IS NULL OR jsonb_typeof(data_flow) = 'array');
