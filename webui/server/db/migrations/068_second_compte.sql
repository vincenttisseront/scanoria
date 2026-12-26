-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.15 (T6) : second compte de test d'une application, et ses droits par
-- rapport au premier (moindres, ou les mêmes). Le premier compte n'en a pas.
ALTER TABLE dast_accounts ADD COLUMN rights text;
ALTER TABLE dast_accounts ADD CONSTRAINT dast_accounts_rights_check
    CHECK ((slot = 1 AND rights IS NULL) OR (slot = 2 AND rights IN ('lower', 'same')));
