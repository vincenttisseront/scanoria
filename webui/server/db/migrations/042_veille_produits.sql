-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.3.3 (docs/VEILLE.md) : CERT-FR (W5), NVD et CPE (W3), produits hors SBOM
-- (W16).

-- W5 : avis et alertes du CERT-FR (feed cert-fr), importés tels que publiés
-- (avis des 365 derniers jours, toutes les alertes). Un import complet
-- remplace la table.
CREATE TABLE certfr_publications (
    ref         text        PRIMARY KEY CHECK (ref ~ '^CERTFR-20[0-9]{2}-(AVI|ALE)-[0-9]{1,5}$'),
    kind        text        NOT NULL CHECK (kind IN ('avis', 'alerte')),
    title       text        NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    first_on    date        NOT NULL,
    revised_on  date        NOT NULL,
    closed_on   date,
    cves        text[]      NOT NULL DEFAULT '{}',
    -- [{vendor, product}] des systèmes touchés, textes du CERT-FR.
    products    jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(products) = 'array'),
    CHECK ((kind = 'alerte') = (ref LIKE '%-ALE-%')),
    CHECK (closed_on IS NULL OR kind = 'alerte')
);
CREATE INDEX certfr_publications_cves ON certfr_publications USING gin (cves);

-- Résumé par CVE, recalculé à chaque import : {refs, alert, alert_open, count}.
-- Une alerte CERT-FR compte comme une exploitation avérée (EXPLOITED_SQL) :
-- elle relève la priorité et la maturité, jamais une gravité ni le verdict.
ALTER TABLE vuln_intel ADD COLUMN certfr jsonb;

-- W3 : CVE du NVD qui ont au moins un critère CPE vulnérable (feed nvd-cpe).
-- L'import est incrémental : une CVE n'est réécrite que si sa date de
-- modification change.
CREATE TABLE nvd_cves (
    vuln_id        text        PRIMARY KEY CHECK (vuln_id ~ '^CVE-[0-9]{4}-[0-9]{4,12}$'),
    last_modified  timestamp   NOT NULL,
    status         text        NOT NULL CHECK (status IN ('received', 'awaiting', 'undergoing', 'analyzed', 'modified', 'deferred')),
    cvss           real        CHECK (cvss BETWEEN 0 AND 10),
    cvss_version   text        CHECK (cvss_version IN ('2.0', '3.0', '3.1', '4.0')),
    truncated      boolean     NOT NULL DEFAULT false
);

-- Critères CPE vulnérables : éditeur et produit en minuscules, version exacte
-- ou plage (bornes incluses ou exclues), comparées par la console. unknown :
-- produit dont le NVD liste plus de critères que le helper n'en garde (500) ;
-- sa version ne peut pas être vérifiée, la correspondance est signalée comme telle.
CREATE TABLE nvd_cpe_matches (
    vuln_id     text        NOT NULL REFERENCES nvd_cves (vuln_id) ON DELETE CASCADE,
    part        text        NOT NULL CHECK (part IN ('a', 'o', 'h')),
    vendor      text        NOT NULL CHECK (length(vendor) BETWEEN 1 AND 100),
    product     text        NOT NULL CHECK (length(product) BETWEEN 1 AND 100),
    version     text        CHECK (length(version) BETWEEN 1 AND 64),
    start_incl  text        CHECK (length(start_incl) BETWEEN 1 AND 64),
    start_excl  text        CHECK (length(start_excl) BETWEEN 1 AND 64),
    end_incl    text        CHECK (length(end_incl) BETWEEN 1 AND 64),
    end_excl    text        CHECK (length(end_excl) BETWEEN 1 AND 64),
    unknown     boolean     NOT NULL DEFAULT false
);
CREATE INDEX nvd_cpe_matches_product ON nvd_cpe_matches (vendor, product);
CREATE INDEX nvd_cpe_matches_vuln ON nvd_cpe_matches (vuln_id);

-- W3 : CPE des composants du SBOM (champ cpe et propriétés syft:cpe23), cinq
-- au plus ; seuls ceux des composants « generic » (binaires, produits
-- embarqués) sont comparés au NVD.
ALTER TABLE sbom_components ADD COLUMN cpes text[] NOT NULL DEFAULT '{}';

-- W16 : produits utilisés sans être embarqués (base, serveur web, CI…),
-- déclarés pour un projet ou pour l'appliance elle-même (project_id NULL).
-- Éditeur et produit au format CPE ; sans version, l'avis est affiché mais
-- aucun résultat n'est créé.
CREATE TABLE declared_products (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id    uuid        REFERENCES projects (id) ON DELETE CASCADE,
    vendor        text        NOT NULL CHECK (vendor ~ '^[a-z0-9][a-z0-9._~!+-]{0,99}$'),
    product       text        NOT NULL CHECK (product ~ '^[a-z0-9][a-z0-9._~!+-]{0,99}$'),
    version       text        CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$'),
    label         text        NOT NULL CHECK (length(label) BETWEEN 1 AND 200),
    -- Proposition acceptée (« ci:jenkins », « appliance:postgresql »…) ou saisie libre (NULL).
    suggested_from text       CHECK (suggested_from ~ '^[a-z0-9][a-z0-9:._-]{0,63}$'),
    created_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX declared_products_key
    ON declared_products (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid), vendor, product);
