-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.4.15 : analyse du code local non poussé, demandée par un client MCP.
-- L'analyse (trigger « local ») est isolée comme un essai : ses résultats vont
-- dans local_findings, jamais dans findings ; ni verdict, ni statut, ni IA.

ALTER TABLE scans DROP CONSTRAINT IF EXISTS scans_trigger_check;
ALTER TABLE scans ADD CONSTRAINT scans_trigger_check CHECK (trigger IN (
    'manual', 'schedule', 'commit', 'webhook', 'api', 'release', 'replay', 'recorrelate', 'trial', 'external',
    'verify', 'remediation', 'dast', 'registry', 'local'));

-- Ticket d'envoi : à usage unique, court, lié à un projet, un utilisateur et un
-- jeton MCP. Seule l'empreinte du secret est conservée.
CREATE TABLE local_upload_tickets (
    secret_sha256 text        PRIMARY KEY CHECK (secret_sha256 ~ '^[0-9a-f]{64}$'),
    project_id    uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    token_id      uuid        NOT NULL REFERENCES mcp_tokens (id) ON DELETE CASCADE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz
);
CREATE INDEX local_upload_tickets_token ON local_upload_tickets (token_id, expires_at);

-- Résultats d'une analyse locale, gardés quelques jours (purge par la console).
CREATE TABLE local_findings (
    scan_id     uuid    NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    fingerprint text    NOT NULL,
    module_id   text    NOT NULL,
    tool        text    NOT NULL,
    rule_id     text    NOT NULL,
    category    text    NOT NULL,
    severity    text    NOT NULL,
    title       text    NOT NULL,
    message     text,
    path        text,
    start_line  integer,
    end_line    integer,
    snippet     text,
    cwe         text[]  NOT NULL DEFAULT '{}',
    vuln_ids    text[]  NOT NULL DEFAULT '{}',
    package     jsonb,
    malicious   boolean NOT NULL DEFAULT false,
    secret_type text,
    suppressed  boolean NOT NULL DEFAULT false,
    PRIMARY KEY (scan_id, fingerprint)
);
