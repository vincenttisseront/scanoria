-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.7 (T3) : compte de test d'une application en ligne. Le navigateur confiné
-- s'y connecte avant chaque test. Le mot de passe est chiffré (credentials),
-- jamais rendu, ni même son début ou sa fin.
CREATE TABLE dast_accounts (
    target_id      uuid        NOT NULL REFERENCES dast_targets (id) ON DELETE CASCADE,
    slot           smallint    NOT NULL DEFAULT 1 CHECK (slot IN (1, 2)),
    credential_id  uuid        NOT NULL REFERENCES credentials (id),
    login_path     text        NOT NULL CHECK (login_path ~ '^/[!-~]*$' AND length(login_path) <= 512),
    marker         text        NOT NULL CHECK (length(marker) BETWEEN 3 AND 120),
    updated_by     bigint      REFERENCES users (id) ON DELETE SET NULL,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (target_id, slot)
);

ALTER TABLE credentials DROP CONSTRAINT credentials_kind_check;
ALTER TABLE credentials ADD CONSTRAINT credentials_kind_check
    CHECK (kind IN ('token', 'ssh-key', 'ai-token', 'app-key', 'webhook-secret', 'oauth-secret',
                    'deploy-token', 'registry-token', 'smtp-password', 'tracker-token', 'runner-token',
                    'target-auth', 'dojo-token',
                    'ldap-bind', 'idp-secret', 'backup-key', 'smb-password', 's3-secret', 'matrix-token',
                    'target-login'));

-- Connexion impossible, ou perdue pendant le test : l'application n'a pas été testée connectée.
ALTER TABLE dast_access DROP CONSTRAINT dast_access_state_check;
ALTER TABLE dast_access ADD CONSTRAINT dast_access_state_check
    CHECK (state IN ('reached', 'filtered', 'auth-required', 'blocked', 'degraded', 'unreachable', 'login-failed'));
