-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.5 (Q7) : fonctions de protection d'un projet, par langue et type de faille.
-- Seules les lignes « approved » et non échues sont transmises à Opengrep ; elles
-- annotent des résultats (hors de « À corriger »), le verdict ne les lit pas.
CREATE TABLE project_sanitizers (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id    uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    language      text NOT NULL CHECK (language IN ('javascript', 'python', 'java', 'go', 'php')),
    cwe           text NOT NULL CHECK (cwe ~ '^CWE-[0-9]{1,5}$'),
    function_name text NOT NULL CHECK (function_name ~ '^[A-Za-z_][A-Za-z0-9_]*((\.|::)[A-Za-z_][A-Za-z0-9_]*)*$' AND length(function_name) <= 404),
    status        text NOT NULL CHECK (status IN ('requested', 'approved', 'refused', 'revoked')),
    reason        text NOT NULL CHECK (length(reason) BETWEEN 3 AND 2000),
    expires_on    date NOT NULL,
    requested_by  bigint REFERENCES users (id) ON DELETE SET NULL,
    -- Origine d'une demande sans compte (.scanoria.yml @ commit).
    requested_via text CHECK (length(requested_via) <= 200),
    requested_at  timestamptz NOT NULL DEFAULT now(),
    decided_by    bigint REFERENCES users (id) ON DELETE SET NULL,
    decided_at    timestamptz,
    decision_reason text CHECK (length(decision_reason) BETWEEN 3 AND 2000),
    CHECK ((status = 'requested') = (decided_at IS NULL))
);
CREATE UNIQUE INDEX project_sanitizers_open ON project_sanitizers (project_id, language, cwe, function_name)
    WHERE status IN ('requested', 'approved');

-- Contenu transmis au runner, rangé par empreinte : une analyse se rejoue à l'identique (G11).
CREATE TABLE sanitizer_sets (
    sha256     text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    content    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
