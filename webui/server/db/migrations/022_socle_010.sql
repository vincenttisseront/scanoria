-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 0.10, socle commun des chantiers A (DAST, § 6.5), B (DefectDojo, H10),
-- C (catalogue privé, F15), D (modules IA K9 à K11) et E (I22, J14).
-- Schéma figé : toute autre colonne ou contrainte se demande à l'intégrateur.

-- 1. Cibles DAST autorisées (§ 6.5). Rien n'est scanné hors de ces lignes.
--    - attestation : déclaration d'autorisation par un administrateur (qui, quand) ;
--    - addresses : adresses résolues et épinglées par le helper root (jamais élargies
--      sans nouvelle confirmation) ;
--    - mode : « passive » par défaut ; « active » seulement avec active_confirmed_*.
--    - kind « ephemeral » (J14) : recette temporaire, expires_at obligatoire.
CREATE TABLE dast_targets (
    id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name                text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$') UNIQUE,
    url                 text        NOT NULL CHECK (url ~ '^https?://[^/@\s]+(/[^\s]*)?$' AND length(url) <= 512),
    owner               text        NOT NULL CHECK (length(owner) BETWEEN 1 AND 200),
    attestation         text        NOT NULL CHECK (length(attestation) BETWEEN 10 AND 2000),
    attested_by         bigint      NOT NULL REFERENCES users (id),
    attested_at         timestamptz NOT NULL DEFAULT now(),
    kind                text        NOT NULL DEFAULT 'permanent' CHECK (kind IN ('permanent', 'ephemeral')),
    expires_at          timestamptz,
    project_id          uuid        REFERENCES projects (id) ON DELETE CASCADE,
    deployment_id       uuid        REFERENCES deployments (id) ON DELETE SET NULL,
    mode                text        NOT NULL DEFAULT 'passive' CHECK (mode IN ('passive', 'active')),
    active_confirmed_by bigint      REFERENCES users (id) ON DELETE SET NULL,
    active_confirmed_at timestamptz,
    addresses           inet[]      NOT NULL DEFAULT '{}',
    auth_credential_id  uuid        REFERENCES credentials (id) ON DELETE SET NULL,
    llm_app             boolean     NOT NULL DEFAULT false,   -- K9, K10 : application LLM
    state               text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'expired', 'removed')),
    created_via         text        NOT NULL DEFAULT 'manual' CHECK (created_via IN ('manual', 'surface', 'recette')),
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT dast_target_ephemeral CHECK ((kind = 'ephemeral') = (expires_at IS NOT NULL)),
    CONSTRAINT dast_target_active_confirmed CHECK (mode = 'passive' OR (active_confirmed_by IS NOT NULL AND active_confirmed_at IS NOT NULL))
);
CREATE INDEX dast_targets_project_idx ON dast_targets (project_id);

-- Analyse DAST : cible visée et mode effectif. NULL : analyse sans DAST.
ALTER TABLE scans
    ADD COLUMN dast_target_id uuid REFERENCES dast_targets (id) ON DELETE SET NULL,
    ADD COLUMN dast_mode      text CHECK (dast_mode IN ('passive', 'active'));
ALTER TABLE scans DROP CONSTRAINT scans_trigger_check;
ALTER TABLE scans ADD CONSTRAINT scans_trigger_check CHECK (trigger IN (
    'manual', 'schedule', 'commit', 'webhook', 'api', 'release', 'replay', 'recorrelate', 'trial', 'external',
    'verify', 'remediation', 'dast', 'registry'));

-- 2. Registres d'images surveillés (H10) et leurs images découvertes.
CREATE TABLE registries (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$') UNIQUE,
    kind          text        NOT NULL CHECK (kind IN ('harbor', 'oci', 'forgejo')),
    base_url      text        NOT NULL CHECK (base_url ~ '^https://[^/@\s]+(/[^\s]*)?$' AND length(base_url) <= 512),
    credential_id uuid        REFERENCES credentials (id) ON DELETE SET NULL,   -- registry-token
    include       text[]      NOT NULL DEFAULT '{}',
    exclude       text[]      NOT NULL DEFAULT '{}',
    enabled       boolean     NOT NULL DEFAULT true,
    last_discovery_at timestamptz,
    last_error    text        CHECK (last_error IS NULL OR length(last_error) <= 2000),
    created_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE registry_images (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    registry_id   uuid        NOT NULL REFERENCES registries (id) ON DELETE CASCADE,
    repository    text        NOT NULL CHECK (length(repository) BETWEEN 1 AND 256),
    tag           text        CHECK (tag IS NULL OR length(tag) BETWEEN 1 AND 128),
    digest        text        NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    project_id    uuid        REFERENCES projects (id) ON DELETE SET NULL,
    last_scan_id  uuid        REFERENCES scans (id) ON DELETE SET NULL,
    scanned_digest text       CHECK (scanned_digest IS NULL OR scanned_digest ~ '^sha256:[0-9a-f]{64}$'),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    gone_at       timestamptz,
    UNIQUE (registry_id, repository, digest)
);
CREATE INDEX registry_images_project_idx ON registry_images (project_id);

-- 3. Catalogues privés (F15) : clé publique d'entreprise ajoutée par un
--    administrateur, à côté de la clé officielle (jamais à sa place).
CREATE TABLE private_catalogs (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$') UNIQUE,
    public_key    text        NOT NULL CHECK (length(public_key) BETWEEN 60 AND 2000),
    fingerprint   text        NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$') UNIQUE,
    index_url     text        CHECK (index_url IS NULL OR index_url ~ '^https://[^\s]+$'),
    enabled       boolean     NOT NULL DEFAULT true,
    index_version bigint      CHECK (index_version IS NULL OR index_version >= 0),
    last_refresh_at timestamptz,
    last_error    text        CHECK (last_error IS NULL OR length(last_error) <= 2000),
    added_by      bigint      NOT NULL REFERENCES users (id),
    added_at      timestamptz NOT NULL DEFAULT now()
);

-- 4. Export vers DefectDojo (module optionnel, B) : une ligne par analyse exportée.
CREATE TABLE defectdojo_exports (
    scan_id       uuid        PRIMARY KEY REFERENCES scans (id) ON DELETE CASCADE,
    product_id    bigint      NOT NULL,
    engagement_id bigint,
    status        text        NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    attempts      integer     NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 20),
    last_error    text        CHECK (last_error IS NULL OR length(last_error) <= 2000),
    sent_at       timestamptz,
    CONSTRAINT dojo_sent CHECK ((status = 'sent') = (sent_at IS NOT NULL))
);

-- 5. Surface d'attaque (I22) : routes, points d'entrée et cibles proposées,
--    par projet et par commit. Rien n'est déclaré sans un administrateur.
CREATE TABLE attack_surfaces (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id    uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    commit_sha    text        NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    data          jsonb       NOT NULL CHECK (jsonb_typeof(data) = 'object' AND pg_column_size(data) <= 262144),
    ai_task_id    uuid REFERENCES ai_tasks (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, commit_sha)
);

-- Secrets chiffrés : authentification d'une cible DAST (en-tête ou cookie),
-- jeton DefectDojo.
ALTER TABLE credentials DROP CONSTRAINT credentials_kind_check;
ALTER TABLE credentials ADD CONSTRAINT credentials_kind_check
    CHECK (kind IN ('token', 'ssh-key', 'ai-token', 'app-key', 'webhook-secret', 'oauth-secret',
                    'deploy-token', 'registry-token', 'smtp-password', 'tracker-token', 'runner-token',
                    'target-auth', 'dojo-token'));

-- I22 (surface).
ALTER TABLE ai_tasks DROP CONSTRAINT ai_tasks_subject_type_check;
ALTER TABLE ai_tasks ADD CONSTRAINT ai_tasks_subject_type_check
    CHECK (subject_type IN ('finding', 'scan', 'testbed', 'rule', 'module', 'license', 'appliance',
                            'exception', 'query', 'release', 'gate',
                            'remediation', 'report', 'conversation', 'ticket', 'surface'));

-- Demandes du helper : autorisation réseau d'une cible DAST pour une analyse (A),
-- catalogue privé (C).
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
    'resolve-dast-target', 'set-private-catalog'));
