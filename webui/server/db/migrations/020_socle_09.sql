-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- Socle de la 0.9 : notifications et rapport mensuel (F10, I20), tickets
-- synchronisés (H9, I26), remédiation automatique et correctifs vérifiés (H8,
-- I4, I13), runners CI (§ 8), assistant « Demander à Scanoria » (I21). Schéma
-- figé par l'intégrateur : toute autre colonne se demande à lui (migration 021).

-- F10 : canaux de notification. « smtp » : serveur, port, expéditeur, TLS
-- (config) et mot de passe chiffré (credential) ; « webhook » : URL HTTPS et
-- secret HMAC chiffré. Jamais de secret dans config.
CREATE TABLE notification_channels (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind          text        NOT NULL CHECK (kind IN ('smtp', 'webhook')),
    name          text        NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    config        jsonb       NOT NULL CHECK (jsonb_typeof(config) = 'object' AND pg_column_size(config) <= 16384),
    credential_id uuid        REFERENCES credentials (id) ON DELETE SET NULL,
    enabled       boolean     NOT NULL DEFAULT true,
    last_error    text        CHECK (length(last_error) <= 1000),
    created_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT notification_webhook_secret CHECK (kind <> 'webhook' OR credential_id IS NOT NULL)
);

-- Abonnements par canal, par événement et par projet (NULL : tous les projets
-- que le destinataire peut voir). user_id : abonnement personnel (courriel de
-- l'utilisateur), NULL : abonnement d'administration.
CREATE TABLE notification_subscriptions (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id  uuid        NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    event       text        NOT NULL CHECK (event IN (
                    'scan.failed', 'scan.summary', 'gate.blocked', 'release.verdict',
                    'deploy.failed', 'secret.new', 'secret.unrevoked', 'finding.kev',
                    'finding.malicious', 'exception.requested', 'exception.expiring',
                    'module.vulnerable', 'feed.stale', 'appliance.alert',
                    'remediation.opened', 'report.monthly')),
    project_id  uuid        REFERENCES projects (id) ON DELETE CASCADE,
    user_id     bigint      REFERENCES users (id) ON DELETE CASCADE,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX notification_subscriptions_unique ON notification_subscriptions
    (channel_id, event, COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid), COALESCE(user_id, 0));

-- Envois : un envoi par canal et par clé de déduplication (contrat 43), relancé
-- avec recul exponentiel, puis abandonné (« dead »). Le contenu n'est pas gardé,
-- seulement son empreinte.
CREATE TABLE notification_deliveries (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id      uuid        NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    event           text        NOT NULL CHECK (event ~ '^[a-z]+\.[a-z-]+$'),
    dedup_key       text        NOT NULL CHECK (length(dedup_key) BETWEEN 1 AND 200),
    project_id      uuid        REFERENCES projects (id) ON DELETE CASCADE,
    status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'dead')),
    attempts        integer     NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 20),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    payload_sha256  text        NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    error           text        CHECK (length(error) <= 1000),
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    CONSTRAINT notification_sent_at CHECK ((status = 'sent') = (sent_at IS NOT NULL)),
    UNIQUE (channel_id, dedup_key)
);
CREATE INDEX notification_deliveries_due ON notification_deliveries (next_attempt_at) WHERE status IN ('pending', 'failed');

-- F10, I20 : rapport mensuel, global (project_id NULL) ou par projet. Le PDF
-- est stocké sur disque, la base garde son empreinte et sa taille.
CREATE TABLE monthly_reports (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    period      date        NOT NULL CHECK (extract(day FROM period) = 1),
    project_id  uuid        REFERENCES projects (id) ON DELETE CASCADE,
    status      text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done', 'error')),
    data        jsonb       CHECK (data IS NULL OR (jsonb_typeof(data) = 'object' AND pg_column_size(data) <= 4194304)),
    pdf_sha256  text        CHECK (pdf_sha256 ~ '^[0-9a-f]{64}$'),
    pdf_size    integer     CHECK (pdf_size BETWEEN 1 AND 52428800),
    error       text        CHECK (length(error) <= 1000),
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT monthly_reports_done CHECK (status <> 'done' OR (data IS NOT NULL AND pdf_sha256 IS NOT NULL AND pdf_size IS NOT NULL))
);
CREATE UNIQUE INDEX monthly_reports_unique ON monthly_reports
    (period, COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid));

-- H9 : gestionnaires de tickets. Une forge déjà connue (forge_id) ou Jira
-- (base_url HTTPS, jeton chiffré). Un projet choisit son gestionnaire ; par
-- défaut, celui de sa forge (principe 8).
CREATE TABLE ticket_trackers (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind          text        NOT NULL CHECK (kind IN ('forgejo', 'github', 'gitlab', 'jira')),
    name          text        NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    forge_id      uuid        REFERENCES forges (id) ON DELETE CASCADE,
    base_url      text        CHECK (base_url ~ '^https://[^/?#@]+(/[^?#@]*)?$'),
    credential_id uuid        REFERENCES credentials (id) ON DELETE SET NULL,
    config        jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config) = 'object' AND pg_column_size(config) <= 16384),
    enabled       boolean     NOT NULL DEFAULT true,
    last_error    text        CHECK (length(last_error) <= 1000),
    created_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ticket_tracker_target CHECK (
        (kind = 'jira' AND base_url IS NOT NULL AND forge_id IS NULL)
        OR (kind <> 'jira' AND forge_id IS NOT NULL))
);
ALTER TABLE projects
    ADD COLUMN ticket_tracker_id uuid REFERENCES ticket_trackers (id) ON DELETE SET NULL,
    ADD COLUMN ticket_project_key text CHECK (ticket_project_key ~ '^[A-Za-z0-9._/-]{1,100}$');

-- Tickets créés par l'appliance. Un ticket peut porter plusieurs résultats
-- (I26 : rattachement plutôt que doublon). L'état distant est relu (H9 :
-- ticket fermé → analyse de vérification).
CREATE TABLE tickets (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tracker_id     uuid        NOT NULL REFERENCES ticket_trackers (id) ON DELETE CASCADE,
    project_id     uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    external_id    text        NOT NULL CHECK (length(external_id) BETWEEN 1 AND 128),
    external_url   text        NOT NULL CHECK (external_url ~ '^https://' AND length(external_url) <= 500),
    state          text        NOT NULL CHECK (state IN ('open', 'closed')),
    title          text        NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    ai_drafted     boolean     NOT NULL DEFAULT false,
    verify_scan_id uuid        REFERENCES scans (id) ON DELETE SET NULL,
    last_synced_at timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    closed_at      timestamptz,
    UNIQUE (tracker_id, external_id)
);
CREATE TABLE ticket_findings (
    ticket_id  uuid        NOT NULL REFERENCES tickets (id) ON DELETE CASCADE,
    finding_id uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    linked_by  text        NOT NULL CHECK (linked_by IN ('created', 'similar', 'manual')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (ticket_id, finding_id)
);
CREATE UNIQUE INDEX ticket_findings_one_ticket ON ticket_findings (finding_id);

-- H8 (Renovate), I4 (correctif IA vérifié), I13 (évaluation). Une PR de
-- correctif IA n'existe que si la vérification a réussi ; aucune n'est
-- fusionnée par l'appliance.
CREATE TABLE remediations (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    source          text        NOT NULL CHECK (source IN ('renovate', 'ai-fix')),
    finding_id      uuid        REFERENCES findings (id) ON DELETE SET NULL,
    state           text        NOT NULL CHECK (state IN ('proposed', 'verifying', 'verified', 'rejected', 'open', 'merged', 'closed', 'error')),
    diff_sha256     text        CHECK (diff_sha256 ~ '^[0-9a-f]{64}$'),
    verification    jsonb       CHECK (verification IS NULL OR (jsonb_typeof(verification) = 'object' AND pg_column_size(verification) <= 65536)),
    verified_at     timestamptz,
    verify_scan_id  uuid        REFERENCES scans (id) ON DELETE SET NULL,
    branch          text        CHECK (branch ~ '^[A-Za-z0-9._/-]{1,200}$'),
    pr_external_id  text        CHECK (length(pr_external_id) BETWEEN 1 AND 128),
    pr_url          text        CHECK (pr_url ~ '^https://' AND length(pr_url) <= 500),
    error           text        CHECK (length(error) <= 1000),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT remediation_ai_verified CHECK (source <> 'ai-fix' OR pr_external_id IS NULL OR verified_at IS NOT NULL),
    CONSTRAINT remediation_ai_finding CHECK (source <> 'ai-fix' OR finding_id IS NOT NULL)
);
CREATE UNIQUE INDEX remediations_pr ON remediations (project_id, pr_external_id) WHERE pr_external_id IS NOT NULL;
CREATE UNIQUE INDEX remediations_ai_active ON remediations (finding_id)
    WHERE source = 'ai-fix' AND state IN ('proposed', 'verifying', 'verified', 'open');

-- § 8 : runners CI auto-hébergés (modules « runner »). Un runner GitHub n'est
-- enregistré que pour des dépôts privés ; le jeton d'enregistrement est
-- chiffré, puis remis au helper root qui l'écrit dans l'unité du module.
CREATE TABLE runner_registrations (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    module_id     text        NOT NULL CHECK (module_id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    forge_id      uuid        NOT NULL REFERENCES forges (id) ON DELETE CASCADE,
    scope         text        NOT NULL CHECK (scope ~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)?$'),
    labels        text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(labels) <= 20),
    credential_id uuid        REFERENCES credentials (id) ON DELETE SET NULL,
    status        text        NOT NULL CHECK (status IN ('pending', 'registered', 'refused', 'removed', 'error')),
    refused_reason text       CHECK (refused_reason IN ('public-repository', 'forge-unreachable', 'billing-unverified')),
    error         text        CHECK (length(error) <= 1000),
    created_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    registered_at timestamptz,
    CONSTRAINT runner_refused CHECK ((status = 'refused') = (refused_reason IS NOT NULL)),
    UNIQUE (module_id, forge_id, scope)
);

-- I21 : conversations de l'assistant, en lecture seule, gardées 30 jours par
-- défaut. Chaque réponse cite ses sources (liens console).
CREATE TABLE ai_conversations (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    context_type text        NOT NULL CHECK (context_type IN ('global', 'project', 'scan', 'finding', 'docs')),
    context_id   text        CHECK (length(context_id) <= 64),
    locale       text        NOT NULL DEFAULT 'fr' CHECK (locale IN ('fr', 'en')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ai_conversation_context CHECK ((context_type IN ('global', 'docs')) = (context_id IS NULL))
);
CREATE INDEX ai_conversations_user_idx ON ai_conversations (user_id, updated_at DESC);
CREATE TABLE ai_messages (
    id              bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    conversation_id uuid        NOT NULL REFERENCES ai_conversations (id) ON DELETE CASCADE,
    role            text        NOT NULL CHECK (role IN ('user', 'assistant')),
    content         text        NOT NULL CHECK (length(content) BETWEEN 1 AND 16000),
    citations       jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(citations) = 'array' AND jsonb_array_length(citations) <= 50),
    ai_task_id      uuid        REFERENCES ai_tasks (id) ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ai_messages_conversation_idx ON ai_messages (conversation_id, id);

-- Secrets chiffrés : mot de passe SMTP (F10), jeton Jira (H9), jeton
-- d'enregistrement de runner (§ 8).
ALTER TABLE credentials DROP CONSTRAINT credentials_kind_check;
ALTER TABLE credentials ADD CONSTRAINT credentials_kind_check
    CHECK (kind IN ('token', 'ssh-key', 'ai-token', 'app-key', 'webhook-secret', 'oauth-secret',
                    'deploy-token', 'registry-token', 'smtp-password', 'tracker-token', 'runner-token'));

-- I4, I13 (remediation), I20 (report), I21 (conversation), I26 (ticket).
ALTER TABLE ai_tasks DROP CONSTRAINT ai_tasks_subject_type_check;
ALTER TABLE ai_tasks ADD CONSTRAINT ai_tasks_subject_type_check
    CHECK (subject_type IN ('finding', 'scan', 'testbed', 'rule', 'module', 'license', 'appliance',
                            'exception', 'query', 'release', 'gate',
                            'remediation', 'report', 'conversation', 'ticket'));

-- § 8 : enregistrement et retrait d'un runner par le helper root (le jeton
-- d'enregistrement n'est écrit que dans l'unité du module).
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
    'register-runner', 'unregister-runner'));
