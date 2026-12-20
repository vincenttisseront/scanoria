-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.4.4 (M6) : serveur d'autorisation OAuth 2.1 intégré pour le point MCP.
-- Une autorisation accordée à un client (Claude Code, claude.ai…) est une ligne
-- de mcp_tokens de type « oauth » : mêmes portées, même restriction de projets,
-- même expiration (90 jours au plus), même révocation que les jetons personnels.
-- Les jetons d'accès (1 heure) et de rafraîchissement (rotation à chaque usage)
-- sont gardés par empreinte dans mcp_oauth_tokens et tombent avec l'autorisation.
ALTER TABLE mcp_tokens
    ADD COLUMN kind      text NOT NULL DEFAULT 'personal' CHECK (kind IN ('personal', 'oauth')),
    ADD COLUMN client_id text CHECK (client_id IS NULL OR length(client_id) BETWEEN 1 AND 512);
ALTER TABLE mcp_tokens DROP CONSTRAINT mcp_tokens_prefix_check;
ALTER TABLE mcp_tokens ADD CONSTRAINT mcp_tokens_prefix_check CHECK (prefix ~ '^sc[po]_[A-Za-z0-9]{4}$');
ALTER TABLE mcp_tokens ADD CONSTRAINT mcp_tokens_oauth_client CHECK ((kind = 'oauth') = (client_id IS NOT NULL));
CREATE INDEX mcp_tokens_client ON mcp_tokens (user_id, client_id) WHERE kind = 'oauth';

-- Clients connus : document de métadonnées (CIMD) mis en cache, ou client
-- enregistré dynamiquement (RFC 7591, gardé pour la compatibilité).
CREATE TABLE mcp_oauth_clients (
    client_id     text        PRIMARY KEY CHECK (length(client_id) BETWEEN 1 AND 512),
    kind          text        NOT NULL CHECK (kind IN ('cimd', 'dcr')),
    client_name   text        NOT NULL CHECK (length(client_name) BETWEEN 1 AND 100),
    redirect_uris text[]      NOT NULL CHECK (cardinality(redirect_uris) BETWEEN 1 AND 10),
    created_at    timestamptz NOT NULL DEFAULT now(),
    fetched_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);

-- Demande d'autorisation en attente de consentement, puis code à usage unique.
CREATE TABLE mcp_oauth_requests (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id       text        NOT NULL CHECK (length(client_id) BETWEEN 1 AND 512),
    -- Émetteur sous lequel le client a commencé (paramètre « iss » du retour, RFC 9207).
    issuer          text        NOT NULL CHECK (issuer ~ '^https://[A-Za-z0-9.:\[\]-]+$' AND length(issuer) <= 300),
    redirect_uri    text        NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 512),
    state           text        CHECK (state IS NULL OR length(state) <= 512),
    code_challenge  text        NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    scopes          text[]      NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    user_id         bigint      REFERENCES users (id) ON DELETE CASCADE,
    code_hash       text        UNIQUE CHECK (code_hash IS NULL OR code_hash ~ '^[0-9a-f]{64}$'),
    code_expires_at timestamptz,
    grant_scopes    text[]      CHECK (grant_scopes IS NULL OR grant_scopes <@ ARRAY['read', 'scan', 'exception:request']::text[]),
    project_ids     uuid[]      CHECK (project_ids IS NULL OR cardinality(project_ids) BETWEEN 1 AND 50),
    grant_days      integer     CHECK (grant_days IS NULL OR grant_days BETWEEN 1 AND 90),
    used_at         timestamptz,
    -- Autorisation créée par l'échange du code : révoquée si le code est rejoué.
    grant_id        uuid        REFERENCES mcp_tokens (id) ON DELETE SET NULL
);
CREATE INDEX mcp_oauth_requests_expires ON mcp_oauth_requests (expires_at);

CREATE TABLE mcp_oauth_tokens (
    token_hash  text        PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    grant_id    uuid        NOT NULL REFERENCES mcp_tokens (id) ON DELETE CASCADE,
    kind        text        NOT NULL CHECK (kind IN ('access', 'refresh')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);
CREATE INDEX mcp_oauth_tokens_grant ON mcp_oauth_tokens (grant_id);
CREATE INDEX mcp_oauth_tokens_expires ON mcp_oauth_tokens (expires_at);
