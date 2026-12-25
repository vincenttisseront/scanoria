-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.8 (Q5) : fonctions vulnérables nommées par les avis (état complet du
-- dernier export d'osv-db), et ce que le code d'un projet en appelle. NULL :
-- jamais regardé. Ni la gravité ni le verdict ne lisent cette colonne.
CREATE TABLE advisory_functions (
    ecosystem   text NOT NULL,
    advisory_id text NOT NULL,
    aliases     text[] NOT NULL DEFAULT '{}',
    source      text NOT NULL CHECK (source IN ('advisory', 'text')),
    functions   jsonb NOT NULL CHECK (jsonb_typeof(functions) = 'array'),
    PRIMARY KEY (ecosystem, advisory_id)
);
CREATE INDEX advisory_functions_id ON advisory_functions (advisory_id);
CREATE INDEX advisory_functions_aliases ON advisory_functions USING gin (aliases);

ALTER TABLE findings ADD COLUMN vulnerable_call jsonb
    CHECK (vulnerable_call IS NULL OR vulnerable_call->>'state' IN ('called', 'imported', 'not-imported', 'unknown'));
