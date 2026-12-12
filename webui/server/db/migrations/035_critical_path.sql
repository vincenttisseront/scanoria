-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- P1 (1.2) : zones critiques d'un projet (docs/CHEMIN-CRITIQUE.md). Calcul
-- déterministe, sans IA, fait à la fin de chaque analyse à partir des index
-- statiques (liste des fichiers de l'arbre, surface-index, reach-index) et de
-- la clé « critical » de .scanoria.yml. Rattaché à l'analyse (donc à son
-- commit) pour rester reproductible (G11) ; remplacé si l'analyse est
-- recalculée, supprimé avec elle.

-- Un calcul par analyse : décompte complet par zone et couverture (G15).
CREATE TABLE critical_runs (
    scan_id      uuid        PRIMARY KEY REFERENCES scans (id) ON DELETE CASCADE,
    project_id   uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    computed_at  timestamptz NOT NULL DEFAULT now(),
    counts       jsonb       NOT NULL,
    coverage     jsonb       NOT NULL,
    truncated    boolean     NOT NULL DEFAULT false
);
CREATE INDEX critical_runs_project_idx ON critical_runs (project_id, computed_at DESC);

-- Fichiers et dépendances en zone (au plus 5 000 lignes par analyse).
CREATE TABLE critical_zones (
    scan_id  uuid NOT NULL REFERENCES critical_runs (scan_id) ON DELETE CASCADE,
    zone     text NOT NULL CHECK (zone IN ('Z1', 'Z2', 'Z3', 'Z4', 'Z5', 'Z6', 'Z7', 'Z8')),
    path     text CHECK (length(path) BETWEEN 1 AND 1024),
    purl     text CHECK (length(purl) BETWEEN 3 AND 1024),
    signal   text NOT NULL CHECK (length(signal) BETWEEN 1 AND 200),
    source   text NOT NULL CHECK (source IN ('auto', 'config')),
    CHECK ((path IS NULL) <> (purl IS NULL))
);
CREATE INDEX critical_zones_scan_idx ON critical_zones (scan_id, zone);

-- Score de criticité d'un résultat dans une analyse : 0 hors zone, 1 à 3 en
-- zone, NULL indéterminé. Lu par le tri par défaut (findings.last_scan_id).
CREATE TABLE finding_criticality (
    finding_id  uuid     NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    scan_id     uuid     NOT NULL REFERENCES critical_runs (scan_id) ON DELETE CASCADE,
    score       smallint CHECK (score BETWEEN 0 AND 3),
    zones       text[]   NOT NULL DEFAULT '{}' CHECK (cardinality(zones) <= 8),
    PRIMARY KEY (finding_id, scan_id)
);
CREATE INDEX finding_criticality_scan_idx ON finding_criticality (scan_id);
