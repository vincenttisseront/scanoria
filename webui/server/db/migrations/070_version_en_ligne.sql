-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.18 (T9) : version en ligne comparée à la version validée.
-- Fichiers publics d'un commit de release, avec leur empreinte Git : [[chemin, empreinte]].
CREATE TABLE release_public_files (
    project_id  uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    commit_sha  text        NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40,64}$'),
    files       jsonb       NOT NULL CHECK (jsonb_typeof(files) = 'array' AND jsonb_array_length(files) <= 300),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, commit_sha)
);

-- Adresse où l'application annonce sa version ; sans ligne, l'appliance la cherche seule.
CREATE TABLE dast_version_sources (
    target_id   uuid        PRIMARY KEY REFERENCES dast_targets (id) ON DELETE CASCADE,
    path        text        NOT NULL CHECK (path ~ '^/[^/\s]' AND length(path) <= 300),
    json_key    text        CHECK (json_key ~ '^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,5}$' AND length(json_key) <= 200),
    updated_by  bigint      REFERENCES users (id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
