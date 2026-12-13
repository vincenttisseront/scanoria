-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.3.5 (docs/VEILLE.md) : signaux des registres (W9), notes de version
-- amont des dépendances directes (W10) et alertes de sécurité des forges (W11).

-- W9 : signaux d'une version de paquet (retirée, dépréciée, éditeur changé,
-- provenance perdue, dépôt archivé, quarantaine), communs à toutes les
-- analyses qui ont ce purl, et dépôt github.com déclaré par le registre.
-- Relus par le helper tous les 7 jours (demande package-dates « signals »).
-- signals NULL : le registre n'a rien rendu pour ce purl (redemandé 7 jours
-- plus tard) ; '{}' : aucun signal.
CREATE TABLE package_signals (
    purl        text        PRIMARY KEY CHECK (purl ~ '^pkg:' AND length(purl) <= 1024),
    signals     jsonb       CHECK (signals IS NULL OR jsonb_typeof(signals) = 'object'),
    repo        text        CHECK (repo IS NULL OR repo ~ '^github\.com/[a-z0-9][a-z0-9-]{0,38}/[a-z0-9._-]{1,100}$'),
    checked_at  timestamptz NOT NULL
);
CREATE INDEX package_signals_repo ON package_signals (repo) WHERE repo IS NOT NULL;
CREATE INDEX package_signals_flagged ON package_signals (purl) WHERE signals <> '{}'::jsonb;

-- W10 : dépôts amont lus (flux Atom public des releases, une fois par jour au
-- plus) et releases dont les notes contiennent un mot-clé de sécurité (365
-- derniers jours). Le texte est public ; il n'est proposé à l'IA qu'après
-- cette détection sans IA (décision D6).
CREATE TABLE upstream_repos (
    repo        text        PRIMARY KEY CHECK (repo ~ '^github\.com/[a-z0-9][a-z0-9-]{0,38}/[a-z0-9._-]{1,100}$'),
    status      text        NOT NULL CHECK (status IN ('ok', 'absent', 'invalid')),
    checked_at  timestamptz NOT NULL
);
CREATE TABLE upstream_releases (
    repo          text        NOT NULL REFERENCES upstream_repos (repo) ON DELETE CASCADE,
    tag           text        NOT NULL CHECK (length(tag) BETWEEN 1 AND 128),
    title         text        NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    url           text        NOT NULL CHECK (url ~ '^https://github\.com/' AND length(url) <= 600),
    published_at  timestamptz NOT NULL,
    keywords      text[]      NOT NULL CHECK (cardinality(keywords) BETWEEN 1 AND 20),
    advisory_ids  text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(advisory_ids) <= 50),
    excerpt       text        NOT NULL CHECK (length(excerpt) <= 4000),
    seen_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repo, tag)
);
CREATE INDEX upstream_releases_published ON upstream_releases (published_at DESC);

-- W11 : alertes de sécurité ouvertes des forges (Dependabot, GitLab), lues en
-- lecture seule par l'application ou le jeton du projet, et état de la
-- dernière lecture. Comparées aux résultats : une alerte que Scanoria ne voit
-- pas est un trou de couverture (G15), jamais un résultat du verdict.
CREATE TABLE forge_alerts (
    project_id  uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    source      text        NOT NULL CHECK (source IN ('dependabot', 'gitlab')),
    alert_key   text        NOT NULL CHECK (alert_key ~ '^[A-Za-z0-9:/._-]{1,100}$'),
    ids         text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(ids) <= 20),
    ecosystem   text        CHECK (ecosystem IS NULL OR length(ecosystem) <= 40),
    package     text        NOT NULL CHECK (length(package) BETWEEN 1 AND 300),
    manifest    text        CHECK (manifest IS NULL OR length(manifest) <= 500),
    severity    text        NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    summary     text        CHECK (summary IS NULL OR length(summary) <= 300),
    url         text        CHECK (url IS NULL OR (url ~ '^https://' AND length(url) <= 600)),
    created_on  timestamptz,
    fetched_at  timestamptz NOT NULL,
    PRIMARY KEY (project_id, source, alert_key)
);
CREATE INDEX forge_alerts_ids ON forge_alerts USING gin (ids);
CREATE TABLE forge_alert_state (
    project_id  uuid        PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    state       text        NOT NULL CHECK (state IN ('ok', 'permission-missing', 'unavailable', 'unsupported', 'error')),
    detail      text        CHECK (detail IS NULL OR length(detail) <= 300),
    alerts      integer     NOT NULL DEFAULT 0 CHECK (alerts >= 0),
    truncated   boolean     NOT NULL DEFAULT false,
    checked_at  timestamptz NOT NULL
);

-- W10 : lecture IA facultative des notes d'une release amont (sujet « upstream »).
ALTER TABLE ai_tasks DROP CONSTRAINT ai_tasks_subject_type_check;
ALTER TABLE ai_tasks ADD CONSTRAINT ai_tasks_subject_type_check
    CHECK (subject_type IN ('finding', 'scan', 'testbed', 'rule', 'module', 'license', 'appliance',
                            'exception', 'query', 'release', 'gate',
                            'remediation', 'report', 'conversation', 'ticket', 'surface', 'upstream'));

-- W10 : demande upstream-releases du helper.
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
    'run-backup', 'restore-backup', 'test-backup-destination', 'configure-service-sso',
    'set-module-update-policy', 'manage-dtrack', 'upstream-releases'));
