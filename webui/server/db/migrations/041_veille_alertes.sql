-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.3.2 (docs/VEILLE.md) : page Veille (W12), alerte immédiate (W13),
-- abonnements par défaut (W17) et couverture de veille (W20).

-- W13 : un avis à haut risque touche un résultat ouvert. Une ligne par résultat,
-- avec les raisons déjà signalées : une raison nouvelle (exploitation avérée
-- après un exploit outillé) alerte à nouveau. « baseline » : résultat déjà à haut
-- risque à la mise en service de l'alerte, repris sans alerte (aucune rafale à
-- la mise à jour), mais une raison nouvelle alerte ensuite.
CREATE TABLE veille_alerts (
    finding_id   uuid        PRIMARY KEY REFERENCES findings (id) ON DELETE CASCADE,
    project_id   uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    advisory     text        NOT NULL CHECK (advisory ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$'),
    reasons      text[]      NOT NULL CHECK (cardinality(reasons) BETWEEN 1 AND 3
                                             AND reasons <@ ARRAY['malicious', 'exploited', 'weaponized']::text[]),
    baseline     boolean     NOT NULL DEFAULT false,
    alerted_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    -- Dernier essai de ticket (H9) : un essai sans suite attend une heure, sans bloquer les autres.
    ticket_tried_at timestamptz
);
CREATE INDEX veille_alerts_project_idx ON veille_alerts (project_id, alerted_at);
CREATE INDEX veille_alerts_recent_idx ON veille_alerts (alerted_at) WHERE NOT baseline;

-- W17 : composants et éditeurs suivis par une personne, en plus de ses fichiers
-- (CODEOWNERS). Le nom est rangé en minuscules, « : » remplacé par « / »
-- (groupe Maven, portée npm, module Go) ; l'écosystème est un type de purl.
CREATE TABLE veille_watches (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind        text        NOT NULL CHECK (kind IN ('component', 'vendor')),
    ecosystem   text        CHECK (ecosystem ~ '^[a-z0-9][a-z0-9.+-]{0,31}$'),
    name        text        NOT NULL CHECK (name ~ '^[^\s]{1,255}$' AND name = lower(name) AND position(':' IN name) = 0),
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX veille_watches_key ON veille_watches (user_id, kind, COALESCE(ecosystem, ''), name);

-- W17 : portée d'un abonnement personnel. « mine » : seulement ce qui touche
-- les fichiers de la personne (CODEOWNERS, F6) ou les composants qu'elle suit.
ALTER TABLE notification_subscriptions
    ADD COLUMN scope text NOT NULL DEFAULT 'all' CHECK (scope IN ('all', 'mine'));
ALTER TABLE notification_subscriptions
    ADD CONSTRAINT notification_subscriptions_scope_user CHECK (scope = 'all' OR user_id IS NOT NULL);

-- W13 : événement veille.alert.
ALTER TABLE notification_subscriptions DROP CONSTRAINT notification_subscriptions_event_check;
ALTER TABLE notification_subscriptions ADD CONSTRAINT notification_subscriptions_event_check
    CHECK (event IN (
        'scan.failed', 'scan.summary', 'gate.blocked', 'release.verdict',
        'deploy.failed', 'secret.new', 'secret.unrevoked', 'finding.kev',
        'finding.malicious', 'exception.requested', 'exception.expiring',
        'module.vulnerable', 'feed.stale', 'appliance.alert',
        'remediation.opened', 'report.monthly', 'backup.failed', 'login.failed',
        'findings.weekly', 'module.update-failed', 'veille.alert'));
