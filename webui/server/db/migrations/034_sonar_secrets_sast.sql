-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- Fil « Corriger les faux positifs de secrets » (1.1.25) : les règles secrets:*
-- de SonarQube (S6698, mot de passe PostgreSQL…) portent l'étiquette « secret »
-- et passaient en secrets « à révoquer », gravité critical, même pour le mot de
-- passe d'une base jetable de CI déjà marqué gitleaks:allow. Comme en 1.1.11
-- (029) pour les CWE d'identifiants codés en dur, seuls les modules de secrets
-- (gitleaks, Trivy) produisent des secrets : ces résultats deviennent SAST, au
-- plus « medium », et leur titre redevient l'identifiant de la règle (il était
-- masqué comme une affectation : « secrets:[secret masqué…] »). Seulement si
-- aucun suivi F7 n'a avancé (état vide ou « à révoquer ») ; le statut de tri
-- est conservé, l'empreinte (G19) ne change pas.

UPDATE findings
   SET category = 'sast',
       secret_type = NULL,
       secret_state = NULL,
       severity = CASE WHEN severity IN ('critical', 'high') THEN 'medium' ELSE severity END,
       title = CASE WHEN title LIKE 'secrets:[%' THEN left(rule_id, 500) ELSE title END,
       updated_at = now()
 WHERE category = 'secrets'
   AND origin = 'module'
   AND tool IN ('sonar-scanner', 'sonarqube')
   AND rule_id LIKE 'secrets:%'
   AND (secret_state IS NULL OR secret_state = 'to-revoke');
