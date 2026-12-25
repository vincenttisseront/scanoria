-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.0 (T1) : accès de chaque module DAST à l'application testée (atteinte,
-- filtrée, bloquée…), déclaré par la garde des outils de l'appliance. Compteurs
-- et codes seulement, rien des réponses de l'application.
CREATE TABLE dast_access (
    scan_id    uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    module_id  text        NOT NULL CHECK (length(module_id) BETWEEN 1 AND 64),
    state      text        NOT NULL CHECK (state IN ('reached', 'filtered', 'auth-required', 'blocked', 'degraded', 'unreachable')),
    detail     jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (pg_column_size(detail) <= 4096),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (scan_id, module_id)
);
CREATE INDEX scans_dast_target_idx ON scans (dast_target_id, queued_at DESC) WHERE dast_target_id IS NOT NULL;
