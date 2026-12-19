-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.3.6 (docs/VEILLE.md) : résumé de veille hebdomadaire (W18). Chaque lundi,
-- les faits de la semaine écoulée sont calculés sans IA (avis apparus dans
-- nos projets, alertes immédiates, corrigés, haut risque encore ouvert,
-- bases trop anciennes) et enregistrés ; l'IA les résume ensuite (texte
-- marqué IA), puis le résumé part aux abonnés de veille.weekly et entre dans
-- le rapport mensuel I20. La vue envoyée à l'IA (sans les projets « aucun
-- envoi à l'IA ») est recalculée au moment de l'envoi, jamais gardée ici.
-- W19 : instantané des bases de veille de chaque analyse, pour G16.

CREATE TABLE veille_digests (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    week          text        NOT NULL UNIQUE CHECK (week ~ '^[0-9]{4}-W[0-9]{2}$'),
    period_start  timestamptz NOT NULL,
    period_end    timestamptz NOT NULL CHECK (period_end > period_start),
    data          jsonb       NOT NULL CHECK (jsonb_typeof(data) = 'object'),
    status        text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    sent_at       timestamptz
);
CREATE INDEX veille_digests_period ON veille_digests (period_start DESC);

-- W18 : sujet « digest » des tâches IA (résumé de veille).
ALTER TABLE ai_tasks DROP CONSTRAINT ai_tasks_subject_type_check;
ALTER TABLE ai_tasks ADD CONSTRAINT ai_tasks_subject_type_check
    CHECK (subject_type IN ('finding', 'scan', 'testbed', 'rule', 'module', 'license', 'appliance',
                            'exception', 'query', 'release', 'gate',
                            'remediation', 'report', 'conversation', 'ticket', 'surface', 'upstream', 'digest'));

-- W18 : événement veille.weekly.
ALTER TABLE notification_subscriptions DROP CONSTRAINT notification_subscriptions_event_check;
ALTER TABLE notification_subscriptions ADD CONSTRAINT notification_subscriptions_event_check
    CHECK (event IN (
        'scan.failed', 'scan.summary', 'gate.blocked', 'release.verdict',
        'deploy.failed', 'secret.new', 'secret.unrevoked', 'finding.kev',
        'finding.malicious', 'exception.requested', 'exception.expiring',
        'module.vulnerable', 'feed.stale', 'appliance.alert',
        'remediation.opened', 'report.monthly', 'backup.failed', 'login.failed',
        'findings.weekly', 'module.update-failed', 'veille.alert', 'veille.weekly'));

-- W19 (G16) : bases de veille installées à la fin de l'analyse, [{id, updated_at,
-- max_age_days}], figées comme scan_modules.feeds (G11). Lues par le gate seulement
-- si une règle de veille est active (exploit_maturity_block_from, threat_block_from).
-- NULL : analyse d'avant la 1.3.6, aucun contrôle.
ALTER TABLE scans ADD COLUMN watch_feeds jsonb
    CHECK (watch_feeds IS NULL OR jsonb_typeof(watch_feeds) = 'array');
