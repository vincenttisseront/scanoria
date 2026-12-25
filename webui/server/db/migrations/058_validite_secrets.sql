-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.3 (Q6) : ce que la forme d'un secret apprend de sa validité, sans
-- interroger personne : { state, expires_at }. Jamais la valeur ; null : inconnu.
ALTER TABLE findings ADD COLUMN secret_validity jsonb CHECK (secret_validity IS NULL OR jsonb_typeof(secret_validity) = 'object');
