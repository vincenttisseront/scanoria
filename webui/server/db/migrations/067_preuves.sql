-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.14 (Q10) : preuve croisée entre un défaut du code et une faille constatée
-- sur l'application en ligne. endpoint : route touchée par un résultat dynamique
-- { method, path, param, observed }, sans valeur ni paramètre d'URL.
ALTER TABLE findings ADD COLUMN endpoint jsonb CHECK (endpoint IS NULL OR jsonb_typeof(endpoint) = 'object');

CREATE TABLE finding_proofs (
    finding_id uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    online_id  uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    level      text NOT NULL CHECK (level IN ('proven', 'probable')),
    basis      text NOT NULL CHECK (basis IN ('route', 'import', 'cve')),
    route      jsonb CHECK (route IS NULL OR jsonb_typeof(route) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, online_id),
    CHECK (finding_id <> online_id)
);
CREATE INDEX finding_proofs_online_idx ON finding_proofs (online_id);
