-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.0, socle commun des chantiers A (LDAP/AD, OIDC), B (connexion unique des
-- modules), C (sauvegardes globales), D (supervision, J10) et E (durcissement,
-- documentation). Schéma figé : toute autre colonne ou contrainte se demande
-- à l'intégrateur.

-- 1. Fournisseurs d'identité de la console (LDAP/AD en LDAPS, OIDC). La
--    configuration ne contient jamais de secret : mot de passe de liaison LDAP
--    (« ldap-bind ») et secret client OIDC (« idp-secret ») sont des
--    credentials chiffrés. group_roles : correspondance groupe → rôle, au
--    format [{"group": "...", "role": "admin|operator|viewer"}] ; aucun groupe
--    correspondant = connexion refusée (jamais de rôle par défaut implicite).
CREATE TABLE auth_providers (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind          text        NOT NULL CHECK (kind IN ('ldap', 'oidc')),
    name          text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$') UNIQUE,
    config        jsonb       NOT NULL CHECK (jsonb_typeof(config) = 'object' AND pg_column_size(config) <= 16384),
    credential_id uuid        REFERENCES credentials (id) ON DELETE SET NULL,
    group_roles   jsonb       NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(group_roles) = 'array' AND pg_column_size(group_roles) <= 16384),
    enabled       boolean     NOT NULL DEFAULT false,
    last_error    text        CHECK (last_error IS NULL OR length(last_error) <= 2000),
    last_test_at  timestamptz,
    created_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
-- Au plus un fournisseur OIDC actif : c'est lui que les modules (chantier B) réutilisent.
CREATE UNIQUE INDEX auth_providers_one_oidc ON auth_providers ((kind)) WHERE kind = 'oidc' AND enabled;

-- Identités externes : un compte de la console par sujet de fournisseur.
CREATE TABLE user_identities (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider_id   uuid        NOT NULL REFERENCES auth_providers (id) ON DELETE CASCADE,
    subject       text        NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
    last_login_at timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider_id, subject),
    UNIQUE (provider_id, user_id)
);

ALTER TABLE users DROP CONSTRAINT users_auth_source_check;
ALTER TABLE users ADD CONSTRAINT users_auth_source_check CHECK (auth_source IN ('local', 'ldap', 'oidc'));
ALTER TABLE users ADD CONSTRAINT users_external_no_password CHECK (auth_source = 'local' OR password_hash IS NULL);

-- 2. Sauvegardes globales (§ 10). Destinations : disque local, partage SMB ou
--    NFS, S3 compatible. Les sauvegardes sont chiffrées par une clé
--    (credential « backup-key »), dont la perte rend les sauvegardes
--    illisibles : la console l'affiche une seule fois à la création.
CREATE TABLE backup_destinations (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name           text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$') UNIQUE,
    kind           text        NOT NULL CHECK (kind IN ('local', 'smb', 'nfs', 's3')),
    config         jsonb       NOT NULL CHECK (jsonb_typeof(config) = 'object' AND pg_column_size(config) <= 16384),
    credential_id  uuid        REFERENCES credentials (id) ON DELETE SET NULL,   -- smb-password ou s3-secret
    retention_days integer     NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 3650),
    retention_count integer    NOT NULL DEFAULT 7 CHECK (retention_count BETWEEN 1 AND 1000),
    enabled        boolean     NOT NULL DEFAULT true,
    last_test_at   timestamptz,
    last_error     text        CHECK (last_error IS NULL OR length(last_error) <= 2000),
    created_by     bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE backup_runs (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    destination_id uuid        NOT NULL REFERENCES backup_destinations (id) ON DELETE CASCADE,
    trigger        text        NOT NULL CHECK (trigger IN ('schedule', 'manual', 'pre-update')),
    status         text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
    started_at     timestamptz,
    finished_at    timestamptz,
    size_bytes     bigint      CHECK (size_bytes IS NULL OR size_bytes >= 0),
    sha256         text        CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$'),
    contents       jsonb       CHECK (contents IS NULL OR (jsonb_typeof(contents) = 'object' AND pg_column_size(contents) <= 65536)),
    error          text        CHECK (error IS NULL OR length(error) <= 2000),
    restore_tested_at timestamptz,
    created_by     bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT backup_succeeded_complete CHECK (status <> 'succeeded' OR (sha256 IS NOT NULL AND size_bytes IS NOT NULL AND finished_at IS NOT NULL))
);
CREATE INDEX backup_runs_destination_idx ON backup_runs (destination_id, created_at DESC);

-- 3. Supervision (J10) : canaux natifs et événements de sauvegarde. Le canal
--    « syslog » (RFC 5424, UDP, TCP ou TLS) reçoit les alertes abonnées et,
--    si sa configuration le demande, le journal d'audit.
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_kind_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_kind_check
    CHECK (kind IN ('smtp', 'webhook', 'mattermost', 'teams', 'matrix', 'syslog'));
ALTER TABLE notification_subscriptions DROP CONSTRAINT notification_subscriptions_event_check;
ALTER TABLE notification_subscriptions ADD CONSTRAINT notification_subscriptions_event_check
    CHECK (event IN (
        'scan.failed', 'scan.summary', 'gate.blocked', 'release.verdict',
        'deploy.failed', 'secret.new', 'secret.unrevoked', 'finding.kev',
        'finding.malicious', 'exception.requested', 'exception.expiring',
        'module.vulnerable', 'feed.stale', 'appliance.alert',
        'remediation.opened', 'report.monthly', 'backup.failed', 'login.failed'));

-- Secrets chiffrés : liaison LDAP, secret client OIDC, clé de chiffrement des
-- sauvegardes, accès SMB et S3, jeton Matrix.
ALTER TABLE credentials DROP CONSTRAINT credentials_kind_check;
ALTER TABLE credentials ADD CONSTRAINT credentials_kind_check
    CHECK (kind IN ('token', 'ssh-key', 'ai-token', 'app-key', 'webhook-secret', 'oauth-secret',
                    'deploy-token', 'registry-token', 'smtp-password', 'tracker-token', 'runner-token',
                    'target-auth', 'dojo-token',
                    'ldap-bind', 'idp-secret', 'backup-key', 'smb-password', 's3-secret', 'matrix-token'));

-- Demandes du helper : sauvegarde et restauration globales, essai d'une
-- destination, configuration de la connexion unique d'un module.
ALTER TABLE helper_requests DROP CONSTRAINT helper_requests_type_check;
ALTER TABLE helper_requests ADD CONSTRAINT helper_requests_type_check CHECK (type IN (
    'set-hostname', 'set-admin-networks', 'issue-certificate',
    'import-certificate', 'check-update', 'apply-update',
    'rollback-update', 'set-update-policy', 'run-selftest',
    'refresh-catalog', 'install-modules', 'uninstall-module',
    'set-module-state', 'update-module', 'check-dns',
    'set-ai-endpoint', 'backup-module', 'restore-module',
    'reset-service-admin', 'refresh-feeds', 'package-dates',
    'export-bundle', 'import-bundle', 'set-mirror', 'trust-key',
    'self-sbom', 'run-canaries', 'start-trial', 'prefetch-images',
    'validate-ruleset', 'sign-release-report', 'sign-attestation',
    'register-runner', 'unregister-runner',
    'resolve-dast-target', 'set-private-catalog',
    'run-backup', 'restore-backup', 'test-backup-destination', 'configure-service-sso'));
