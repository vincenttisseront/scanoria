-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.9 (T4) : relevés d'un contrôle d'application en ligne (routes du code et
-- routes en ligne), un par analyse, module et nature. Supprimés avec l'analyse.
CREATE TABLE dast_facts (
    scan_id     uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    module_id   text        NOT NULL,
    kind        text        NOT NULL CHECK (kind ~ '^[a-z][a-z-]{0,39}$'),
    data        jsonb       NOT NULL CHECK (jsonb_typeof(data) = 'object' AND pg_column_size(data) <= 262144),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (scan_id, module_id, kind)
);
