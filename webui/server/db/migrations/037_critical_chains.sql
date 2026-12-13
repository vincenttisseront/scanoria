-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- P3 (1.2) : chaînes toxiques d'une analyse (docs/CHEMIN-CRITIQUE.md § 3.3).
-- Une chaîne C1–C6 est rattachée au résultat qui la porte, dans le calcul du
-- chemin critique de l'analyse : remplacée et supprimée avec lui. Elle ne
-- change ni la gravité ni le score ; elle n'entre dans le verdict que si la
-- règle critical_chains_block du gate est activée (inactive par défaut).
CREATE TABLE critical_chains (
    scan_id     uuid  NOT NULL REFERENCES critical_runs (scan_id) ON DELETE CASCADE,
    finding_id  uuid  NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    chain       text  NOT NULL CHECK (chain IN ('C1', 'C2', 'C3', 'C4', 'C5', 'C6')),
    evidence    jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(evidence) = 'object' AND pg_column_size(evidence) <= 4096),
    PRIMARY KEY (scan_id, finding_id, chain)
);
CREATE INDEX critical_chains_finding_idx ON critical_chains (finding_id);
