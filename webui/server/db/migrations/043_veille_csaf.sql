-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.3.4 (docs/VEILLE.md) : avis CSAF et VEX des éditeurs (W6), feed csaf.

-- Documents CSAF publics des fournisseurs de confiance (365 derniers jours),
-- importés tels que réduits par le helper. L'import est incrémental : un
-- document n'est réécrit que si son horodatage de publication change.
CREATE TABLE csaf_documents (
    url          text        PRIMARY KEY CHECK (url ~ '^https://' AND length(url) <= 2048),
    stamp        text        NOT NULL CHECK (length(stamp) BETWEEN 10 AND 40),
    publisher    text        NOT NULL CHECK (length(publisher) BETWEEN 1 AND 100),
    namespace    text        NOT NULL CHECK (length(namespace) BETWEEN 1 AND 200),
    doc_id       text        NOT NULL CHECK (length(doc_id) BETWEEN 1 AND 100),
    title        text        NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    released_on  date        NOT NULL,
    cves         text[]      NOT NULL DEFAULT '{}',
    -- Paires « éditeur:produit » (minuscules) des CPE de l'arbre des produits.
    cpes         text[]      NOT NULL DEFAULT '{}',
    truncated    boolean     NOT NULL DEFAULT false
);
CREATE INDEX csaf_documents_cves ON csaf_documents USING gin (cves);
CREATE INDEX csaf_documents_cpes ON csaf_documents USING gin (cpes);

-- Déclarations « non affecté » (VEX éditeur) d'un produit identifié par un
-- purl : type, nom comparé (minuscules, espace de noms compris) et nom seul
-- (paquets de système), version sans époque. Information seulement : une
-- exception reste une demande approuvée par une personne (F5, J15).
CREATE TABLE csaf_not_affected (
    url            text     NOT NULL REFERENCES csaf_documents (url) ON DELETE CASCADE,
    vuln_id        text     NOT NULL CHECK (vuln_id ~ '^CVE-[0-9]{4}-[0-9]{4,12}$'),
    ptype          text     NOT NULL CHECK (ptype ~ '^[a-z][a-z0-9.+-]{0,31}$'),
    full_name      text     NOT NULL CHECK (length(full_name) BETWEEN 1 AND 500),
    name           text     NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    version        text     NOT NULL CHECK (length(version) BETWEEN 1 AND 128),
    justification  text     CHECK (justification IN ('component_not_present', 'vulnerable_code_not_present',
                                    'vulnerable_code_cannot_be_controlled_by_adversary', 'vulnerable_code_not_in_execute_path',
                                    'inline_mitigations_already_exist')),
    purl           text     NOT NULL CHECK (length(purl) BETWEEN 1 AND 800)
);
CREATE INDEX csaf_not_affected_lookup ON csaf_not_affected (vuln_id, version);
CREATE INDEX csaf_not_affected_url ON csaf_not_affected (url);

-- Résumé par CVE, recalculé à chaque import : {refs: [{publisher, id, url}], count, publishers}.
ALTER TABLE vuln_intel ADD COLUMN csaf jsonb;
