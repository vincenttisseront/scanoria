-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.12 (Q8) : réunion des deux lectures d'une contre-expertise.
CREATE INDEX ai_tasks_counter_idx ON ai_tasks (kind, subject_id, locale) WHERE status = 'done' AND kind IN ('refute-finding', 'prove-finding');
