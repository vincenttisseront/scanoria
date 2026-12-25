-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.2 (T2) : surveillance des applications en ligne. Un test en lecture seule
-- par semaine pour chaque cible permanente rattachée à un projet, même sans
-- commit ; seuls les écarts sont signalés.

-- Réglage d'une cible ; sans ligne, les défauts : active, départ entre 1 h et 5 h
-- (heure de l'appliance). Deux heures égales : toute la journée.
CREATE TABLE dast_monitoring (
    target_id   uuid        PRIMARY KEY REFERENCES dast_targets (id) ON DELETE CASCADE,
    enabled     boolean     NOT NULL DEFAULT true,
    hour_from   smallint    NOT NULL DEFAULT 1 CHECK (hour_from BETWEEN 0 AND 23),
    hour_to     smallint    NOT NULL DEFAULT 5 CHECK (hour_to BETWEEN 0 AND 23),
    updated_by  bigint      REFERENCES users (id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Analyses lancées par la surveillance : elles ne notifient que les écarts.
CREATE TABLE dast_monitor_runs (
    scan_id     uuid        PRIMARY KEY REFERENCES scans (id) ON DELETE CASCADE,
    target_id   uuid        NOT NULL REFERENCES dast_targets (id) ON DELETE CASCADE,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX dast_monitor_runs_target ON dast_monitor_runs (target_id, created_at DESC);

ALTER TABLE notification_subscriptions DROP CONSTRAINT notification_subscriptions_event_check;
ALTER TABLE notification_subscriptions ADD CONSTRAINT notification_subscriptions_event_check
    CHECK (event IN (
        'scan.failed', 'scan.summary', 'gate.blocked', 'release.verdict',
        'deploy.failed', 'secret.new', 'secret.unrevoked', 'finding.kev',
        'finding.malicious', 'exception.requested', 'exception.expiring',
        'module.vulnerable', 'feed.stale', 'appliance.alert',
        'remediation.opened', 'report.monthly', 'backup.failed', 'login.failed',
        'findings.weekly', 'module.update-failed', 'veille.alert', 'veille.weekly',
        'online.changed'));
