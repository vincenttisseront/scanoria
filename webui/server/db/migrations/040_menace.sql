-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.3.1 : veille vulnérabilités, menace réelle (docs/VEILLE.md, W2, W4, W7, W14).
-- Chaque nouvelle source de veille garde sa ligne d'export (contrôlée par zod à
-- l'import, sans vuln_id) dans sa propre colonne de vuln_intel : un import
-- complet remplace la colonne de sa source et efface ce qui n'y figure plus,
-- sans toucher aux autres sources (EPSS, KEV, alias). La maturité
-- d'exploitation (W7) et l'indice de menace (W14) sont calculés à la lecture
-- (server/intel/lookup.ts) : rien n'est figé dans un résultat ni dans un verdict
-- passé (G11).
ALTER TABLE vuln_intel
    ADD COLUMN cvelist    jsonb CHECK (cvelist IS NULL OR jsonb_typeof(cvelist) = 'object'),
    ADD COLUMN euvd       jsonb CHECK (euvd IS NULL OR jsonb_typeof(euvd) = 'object'),
    ADD COLUMN exploitdb  jsonb CHECK (exploitdb IS NULL OR jsonb_typeof(exploitdb) = 'object'),
    ADD COLUMN metasploit jsonb CHECK (metasploit IS NULL OR jsonb_typeof(metasploit) = 'object'),
    ADD COLUMN nuclei     jsonb CHECK (nuclei IS NULL OR jsonb_typeof(nuclei) = 'object');
