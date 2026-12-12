-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- P2 (1.2) : chemins d'attaque d'une analyse (docs/CHEMIN-CRITIQUE.md § 4).
-- Une route HTTP relevée par surface-index, la suite des fichiers qui la
-- relient, par les imports internes (reach-index), au fichier d'un résultat
-- SAST ou à l'import du composant d'un résultat de dépendance. Calcul
-- déterministe rattaché au calcul du chemin critique de l'analyse, remplacé
-- et supprimé avec lui. N'entre ni dans le score ni dans le verdict.
CREATE TABLE critical_paths (
    scan_id     uuid     NOT NULL REFERENCES critical_runs (scan_id) ON DELETE CASCADE,
    finding_id  uuid     NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    rank        smallint NOT NULL CHECK (rank BETWEEN 0 AND 2),
    kind        text     NOT NULL CHECK (kind IN ('sink', 'dependency')),
    entry       jsonb    NOT NULL,
    chain       text[]   NOT NULL CHECK (cardinality(chain) BETWEEN 1 AND 10),
    target      text     NOT NULL CHECK (length(target) BETWEEN 1 AND 1024),
    PRIMARY KEY (scan_id, finding_id, rank)
);
CREATE INDEX critical_paths_finding_idx ON critical_paths (finding_id);
