-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.10 (Q3) : règles gardées pour chercher les variantes d'un résultat confirmé.
CREATE TABLE variant_rules (
    finding_id uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    ruleset_id uuid NOT NULL REFERENCES rulesets (id) ON DELETE CASCADE,
    rule_id    text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 200),
    version    integer NOT NULL CHECK (version > 0),
    created_by bigint REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, ruleset_id, rule_id)
);
