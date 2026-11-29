-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 0.9, chantiers A (F10, contrat 43) et B (H9, I26) : envois de notifications
-- rejouables et par destinataire ; tickets automatiques réglables par projet.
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
