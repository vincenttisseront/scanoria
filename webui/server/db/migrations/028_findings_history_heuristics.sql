-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- Fil « Réduire les faux positifs des rapports » (1.1.11) :
-- 1. historical : résultat vu seulement dans l'historique Git (le fichier
--    n'existe plus dans l'arbre analysé), marqué par le runner ; origin_commit :
--    commit où l'outil l'a vu (gitleaks en mode historique). Le rapport le dit,
--    au lieu de présenter l'emplacement comme du code actuel.
-- 2. Reclassement : un identifiant codé en dur (CWE-259/321/798) relevé par un
--    analyseur de code (Bandit B105–B107, Opengrep, SonarQube…) n'est plus un
--    secret à révoquer (F7) mais un résultat SAST ; seuls les modules de
--    secrets (gitleaks, Trivy) produisent des secrets. Les résultats déjà en
--    base sont reclassés ici, comme les prochaines ingestions le font. Le
--    statut de tri est conservé ; l'empreinte (G19) ne change pas.

ALTER TABLE findings
    ADD COLUMN historical boolean NOT NULL DEFAULT false,
    ADD COLUMN origin_commit text CHECK (origin_commit IS NULL OR origin_commit ~ '^[0-9a-f]{7,40}$');

UPDATE findings
   SET category = CASE WHEN tool IN ('checkov', 'kics') THEN 'iac' ELSE 'sast' END,
       secret_type = NULL,
       secret_state = NULL,
       updated_at = now()
 WHERE category = 'secrets'
   AND origin = 'module'
   AND tool NOT IN ('gitleaks', 'trivy')
   AND cwe && ARRAY['CWE-259', 'CWE-321', 'CWE-798']::text[];
