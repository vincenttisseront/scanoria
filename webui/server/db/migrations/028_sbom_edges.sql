-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- Graphe de dépendances d'un SBOM : liens « parent dépend de enfant » entre
-- composants d'une même analyse, lus dans dependencies[] du document
-- CycloneDX (Syft). La racine (l'application) n'y figure pas : ses
-- dépendances directes sont déjà marquées sbom_components.direct. Sert au
-- chemin d'introduction d'un composant vulnérable dans la fiche d'un
-- résultat. Remplacé avec les composants à chaque ingestion du SBOM.

CREATE TABLE sbom_edges (
    scan_id      uuid NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    parent_purl  text NOT NULL CHECK (length(parent_purl) BETWEEN 5 AND 1024),
    child_purl   text NOT NULL CHECK (length(child_purl) BETWEEN 5 AND 1024),
    PRIMARY KEY (scan_id, parent_purl, child_purl),
    CHECK (parent_purl <> child_purl)
);
CREATE INDEX sbom_edges_child_idx ON sbom_edges (scan_id, child_purl);
