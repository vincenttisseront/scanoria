-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 0.9, chantiers A (F10, contrat 43), B (H9, I26) et C (H8, I4, I13) : envois
-- de notifications rejouables et par destinataire ; tickets automatiques
-- réglables par projet ; analyses de vérification et de remédiation.
-- 1. data : données structurées de l'événement (contrat 43, jamais de secret,
--    jamais de texte libre non nettoyé), nécessaires pour rendre à nouveau le
--    message à chaque relance. Effacées (NULL) dès que l'envoi est « sent » ou
--    « dead » : le contenu n'est pas gardé au-delà de l'envoi.
-- 2. user_id : destinataire d'un abonnement personnel (courriel de
--    l'utilisateur, langue et droits relus à l'envoi). NULL : destinataires du
--    canal (webhook, ou adresses fixes d'un canal SMTP).
--    La clé unique devient (canal, dedup_key, destinataire) : deux
--    administrateurs abonnés au même canal SMTP reçoivent chacun leur envoi.
ALTER TABLE notification_deliveries
    ADD COLUMN data    jsonb  CHECK (data IS NULL OR (jsonb_typeof(data) = 'object' AND pg_column_size(data) <= 65536)),
    ADD COLUMN user_id bigint REFERENCES users (id) ON DELETE CASCADE,
    ADD CONSTRAINT notification_data_cleared CHECK (status IN ('pending', 'failed') OR data IS NULL);
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_channel_id_dedup_key_key;
CREATE UNIQUE INDEX notification_deliveries_unique ON notification_deliveries
    (channel_id, dedup_key, COALESCE(user_id, 0));
-- Regroupement des rafales (fenêtre de 10 minutes) : recherche du dernier
-- envoi d'un même groupe.
CREATE INDEX notification_deliveries_group ON notification_deliveries
    (channel_id, event, project_id, user_id, created_at DESC);

-- 1. Gravité minimale de création automatique d'un ticket, réglable par projet
--    (brief B, H9 point 2 : défaut « high ») ; « off » : aucun ticket
--    automatique pour ce projet (création à la main toujours possible).
-- 2. Commentaires envoyés une seule fois, même après un redémarrage :
--    - ticket_findings.fixed_notified_at : « corrigé par l'analyse n » posé ;
--    - tickets.verify_notified_at : issue de l'analyse de vérification
--      lancée à la fermeture traitée (commentaire « toujours présent » posé,
--      ou rien à dire). Remis à NULL si le ticket est rouvert.

ALTER TABLE projects
    ADD COLUMN ticket_min_severity text NOT NULL DEFAULT 'high'
        CHECK (ticket_min_severity IN ('critical', 'high', 'medium', 'low', 'info', 'off'));

ALTER TABLE ticket_findings ADD COLUMN fixed_notified_at timestamptz;

ALTER TABLE tickets ADD COLUMN verify_notified_at timestamptz;

-- Passe de synchronisation : tickets ouverts les moins récemment relus d'abord.
CREATE INDEX tickets_sync_idx ON tickets (state, last_synced_at NULLS FIRST);

--
-- 1. Deux déclencheurs d'analyse qui n'écrivent JAMAIS dans findings, ne
--    rendent aucun verdict publié et ne posent aucun statut de commit :
--    - 'verify'      : vérification d'un correctif IA (contrat 46). Le plan
--                      est réduit au seul module concerné, repris du plan de
--                      l'analyse d'origine (même image par empreinte, mêmes
--                      bases, G11) ; le diff est appliqué par le runner sur la
--                      copie de travail du commit analysé. Toujours rattachée
--                      à une remédiation.
--    - 'remediation' : exécution de Renovate CE (H8) pour un projet, dans un
--                      conteneur jetable dont le seul réseau va vers la forge
--                      et les registres déclarés.
-- 2. Le diff exact vérifié est gardé avec la remédiation (la PR brouillon
--    reprend ces octets, contrôlés par diff_sha256).
-- 3. Une PR Renovate au plus par dépendance ouverte, par projet.

ALTER TABLE scans DROP CONSTRAINT scans_trigger_check;
ALTER TABLE scans ADD CONSTRAINT scans_trigger_check CHECK (trigger IN (
    'manual', 'schedule', 'commit', 'webhook', 'api', 'release', 'replay', 'recorrelate', 'trial', 'external',
    'verify', 'remediation'));
ALTER TABLE scans ADD COLUMN remediation_id uuid REFERENCES remediations (id) ON DELETE CASCADE;
ALTER TABLE scans ADD CONSTRAINT scans_remediation_id CHECK ((trigger = 'verify') = (remediation_id IS NOT NULL));

-- Diff unifié proposé (I4), au plus 64 Kio ; présent si et seulement si son empreinte l'est.
ALTER TABLE remediations ADD COLUMN diff text CHECK (diff IS NULL OR length(diff) BETWEEN 1 AND 65536);
ALTER TABLE remediations ADD CONSTRAINT remediation_diff_sha CHECK ((diff IS NULL) = (diff_sha256 IS NULL));
-- Analyse dont le commit sert de base (I4 : analyse du résultat ; H8 : exécution Renovate).
ALTER TABLE remediations ADD COLUMN source_scan_id uuid REFERENCES scans (id) ON DELETE SET NULL;
-- Tâche IA propose-fix d'origine (I4).
ALTER TABLE remediations ADD COLUMN ai_task_id uuid REFERENCES ai_tasks (id) ON DELETE SET NULL;
-- H8 : dépendance visée {ecosystem, name, from, to, vuln_ids, kev, epss}.
ALTER TABLE remediations ADD COLUMN package jsonb
    CHECK (package IS NULL OR (jsonb_typeof(package) = 'object' AND pg_column_size(package) <= 4096));
ALTER TABLE remediations ADD CONSTRAINT remediation_renovate_package CHECK (source <> 'renovate' OR package IS NOT NULL);
-- I13 : commentaire d'évaluation publié dans la PR (mis à jour en place).
ALTER TABLE remediations ADD COLUMN pr_comment_id text CHECK (length(pr_comment_id) BETWEEN 1 AND 128);
CREATE UNIQUE INDEX remediations_renovate_open ON remediations (project_id, (package->>'ecosystem'), (package->>'name'))
    WHERE source = 'renovate' AND state IN ('proposed', 'open');
CREATE INDEX remediations_project_idx ON remediations (project_id, created_at DESC);
