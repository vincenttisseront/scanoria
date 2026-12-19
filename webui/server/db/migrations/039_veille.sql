-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.3.0 : veille vulnérabilités (docs/VEILLE.md), W1, W8 et W15.

-- W1 et W15 : changements des avis OSV publiés par le helper (feed osv-db,
-- export osv-db.jsonl.gz). Un événement par avis, écosystème, nature du
-- changement et date de modification amont ; idempotent d'un import à l'autre.
-- Les paquets touchés servent à la re-corrélation ciblée (W1), l'historique
-- s'affiche sur la fiche résultat (W15).
CREATE TABLE advisory_events (
    id           bigserial   PRIMARY KEY,
    source       text        NOT NULL CHECK (source IN ('osv')),
    advisory_id  text        NOT NULL CHECK (advisory_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$'),
    ecosystem    text        NOT NULL CHECK (length(ecosystem) BETWEEN 1 AND 64),
    change       text        NOT NULL CHECK (change IN ('new', 'modified', 'withdrawn', 'removed')),
    modified_at  timestamptz,
    withdrawn_at timestamptz,
    aliases      text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(aliases) <= 20),
    packages     text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(packages) <= 50),
    seen_at      timestamptz NOT NULL,
    imported_at  timestamptz NOT NULL DEFAULT now(),
    -- Re-corrélation ciblée faite (W1) : null tant que les projets touchés n'ont pas été recherchés.
    matched_at   timestamptz
);
CREATE UNIQUE INDEX advisory_events_key ON advisory_events
    (source, advisory_id, ecosystem, change, COALESCE(modified_at, '-infinity'::timestamptz));
CREATE INDEX advisory_events_id_idx ON advisory_events (advisory_id);
CREATE INDEX advisory_events_aliases_idx ON advisory_events USING gin (aliases);
CREATE INDEX advisory_events_pending_idx ON advisory_events (imported_at) WHERE matched_at IS NULL;

-- W15 : avis retirés (withdrawn) connus de la base OSV active, remplacés à chaque import.
CREATE TABLE advisories_withdrawn (
    source       text        NOT NULL CHECK (source IN ('osv')),
    advisory_id  text        NOT NULL CHECK (advisory_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$'),
    ecosystem    text        NOT NULL CHECK (length(ecosystem) BETWEEN 1 AND 64),
    withdrawn_at timestamptz,
    aliases      text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(aliases) <= 20),
    PRIMARY KEY (source, advisory_id, ecosystem)
);
CREATE INDEX advisories_withdrawn_aliases_idx ON advisories_withdrawn USING gin (aliases);

-- W8 : fins de vie des produits (feed eol, endoflife.date), remplacées à chaque import.
CREATE TABLE eol_products (
    product     text        PRIMARY KEY CHECK (product ~ '^[a-z0-9][a-z0-9._+-]{0,99}$'),
    label       text        NOT NULL CHECK (length(label) BETWEEN 1 AND 200),
    category    text        CHECK (length(category) <= 100),
    purls       text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(purls) <= 60),
    cpes        text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(cpes) <= 60),
    releases    jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(releases) = 'array'),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX eol_products_purls_idx ON eol_products USING gin (purls);
