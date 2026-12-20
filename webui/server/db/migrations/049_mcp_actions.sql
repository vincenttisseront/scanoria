-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.4.2 (M4, M5) : outils d'action MCP.
-- - Une demande d'exception peut venir de MCP (requested_via « mcp ») : elle est
--   toujours non humaine et suit le circuit F5 (demande, puis approbation par un
--   administrateur qui n'est ni le demandeur ni le propriétaire du jeton).
-- - Analyses lancées par MCP, une ligne par appel accepté : quota de 20 par heure
--   et par jeton, compté sous verrou. Purgées après un jour avec le journal.
ALTER TABLE exceptions DROP CONSTRAINT exceptions_requested_via_check;
ALTER TABLE exceptions ADD CONSTRAINT exceptions_requested_via_check
    CHECK (requested_via IN ('console', 'api', 'pr-comment', 'tool-import', 'config', 'mcp'));

CREATE TABLE mcp_scan_requests (
    id        bigserial   PRIMARY KEY,
    at        timestamptz NOT NULL DEFAULT now(),
    token_id  uuid        NOT NULL REFERENCES mcp_tokens (id) ON DELETE CASCADE,
    scan_id   uuid        REFERENCES scans (id) ON DELETE SET NULL
);
CREATE INDEX mcp_scan_requests_token ON mcp_scan_requests (token_id, at DESC);
