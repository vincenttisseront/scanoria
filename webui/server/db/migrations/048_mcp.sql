-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.4.0 (M2, M8) : jetons MCP personnels et journal des appels MCP.
-- Un jeton « scp_… » appartient à un utilisateur ; seule son empreinte est
-- gardée. Son expiration est obligatoire (90 jours au plus, contrôlé par la
-- console). project_ids NULL = tous les projets que l'utilisateur voit.
-- Le journal ne garde aucun contenu : outil, projet, durée et taille.
CREATE TABLE mcp_tokens (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name          text        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    token_hash    text        NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    prefix        text        NOT NULL CHECK (prefix ~ '^scp_[A-Za-z0-9]{4}$'),
    scopes        text[]      NOT NULL DEFAULT '{read}'
                              CHECK (cardinality(scopes) >= 1 AND scopes <@ ARRAY['read', 'scan', 'exception:request']::text[]),
    project_ids   uuid[]      CHECK (project_ids IS NULL OR cardinality(project_ids) BETWEEN 1 AND 50),
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    last_used_at  timestamptz,
    revoked_at    timestamptz,
    revoked_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    CHECK (expires_at > created_at)
);
CREATE INDEX mcp_tokens_user ON mcp_tokens (user_id, created_at DESC);

CREATE TABLE mcp_calls (
    id              bigserial   PRIMARY KEY,
    at              timestamptz NOT NULL DEFAULT now(),
    token_id        uuid        REFERENCES mcp_tokens (id) ON DELETE SET NULL,
    user_id         bigint      REFERENCES users (id) ON DELETE SET NULL,
    method          text        NOT NULL CHECK (method ~ '^[a-z][a-zA-Z/_]{0,63}$'),
    tool            text        CHECK (tool IS NULL OR tool ~ '^[a-z][a-z0-9_]{0,63}$'),
    project_id      uuid        REFERENCES projects (id) ON DELETE SET NULL,
    outcome         text        NOT NULL CHECK (outcome IN ('ok', 'error', 'denied')),
    error_code      text        CHECK (error_code IS NULL OR error_code ~ '^E_[A-Z0-9_]{1,60}$'),
    duration_ms     integer     NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    response_bytes  integer     NOT NULL DEFAULT 0 CHECK (response_bytes >= 0)
);
CREATE INDEX mcp_calls_at ON mcp_calls (at DESC);
CREATE INDEX mcp_calls_token ON mcp_calls (token_id, at DESC);
