-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- Demande du fil « Ajouter rapports PDF et export planifié » (amélioration 20) :
-- événement de notification findings.weekly (vue consolidée de la semaine,
-- envoyée le lundi aux abonnés, CSV joint au courriel). Numéro à fixer par
-- l'intégrateur (prochaine migration libre).

ALTER TABLE notification_subscriptions DROP CONSTRAINT notification_subscriptions_event_check;
ALTER TABLE notification_subscriptions ADD CONSTRAINT notification_subscriptions_event_check
    CHECK (event IN (
        'scan.failed', 'scan.summary', 'gate.blocked', 'release.verdict',
        'deploy.failed', 'secret.new', 'secret.unrevoked', 'finding.kev',
        'finding.malicious', 'exception.requested', 'exception.expiring',
        'module.vulnerable', 'feed.stale', 'appliance.alert',
        'remediation.opened', 'report.monthly', 'backup.failed', 'login.failed',
        'findings.weekly'));
