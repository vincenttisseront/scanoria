-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.5.0 (Q9) : fiabilité mesurée par règle.
-- human_label garde le dernier jugement d'une PERSONNE sur un résultat (« real »
-- ou « false-positive »), même quand le résultat est corrigé ensuite et perd son
-- statut. Un tri en masse (F4), l'IA ou un compte non humain ne jugent pas : le
-- déclencheur les ignore. Aucun effet sur le verdict.
ALTER TABLE findings
    ADD COLUMN human_label text CHECK (human_label IN ('real', 'false-positive')),
    ADD COLUMN human_label_at timestamptz,
    ADD COLUMN human_label_by bigint REFERENCES users (id) ON DELETE SET NULL;

CREATE FUNCTION findings_human_label() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    who bigint;
    label text;
BEGIN
    -- Confirmation d'un résultat proposé par l'IA.
    IF NEW.ai_confirmed_by IS NOT NULL AND NEW.ai_confirmed_by IS DISTINCT FROM OLD.ai_confirmed_by THEN
        who := NEW.ai_confirmed_by;
        label := 'real';
    -- Tri direct ou approbation d'une exception : une règle F4 garde triage_rule_id.
    -- Retour à « nouveau » : la personne se ravise, sauf quand une exception est
    -- levée (accepted → new) : le défaut reste réel, seul son report est retiré.
    ELSIF NEW.status_by IS NOT NULL AND NEW.triage_rule_id IS NULL
          AND (NEW.status, NEW.status_by, NEW.status_at) IS DISTINCT FROM (OLD.status, OLD.status_by, OLD.status_at)
          AND NOT (OLD.status = 'accepted' AND NEW.status = 'new') THEN
        who := NEW.status_by;
        label := CASE NEW.status WHEN 'confirmed' THEN 'real' WHEN 'accepted' THEN 'real' WHEN 'false-positive' THEN 'false-positive' END;
    END IF;
    -- Suivi d'un secret (F7) : « révoqué » prouve que c'en était un.
    IF NEW.secret_state = 'revoked' AND NEW.secret_state_by IS NOT NULL AND OLD.secret_state IS DISTINCT FROM 'revoked' THEN
        who := NEW.secret_state_by;
        label := 'real';
    END IF;
    IF who IS NOT NULL AND EXISTS (SELECT 1 FROM users u WHERE u.id = who AND u.kind = 'human') THEN
        NEW.human_label := label;
        NEW.human_label_at := CASE WHEN label IS NULL THEN NULL ELSE now() END;
        NEW.human_label_by := CASE WHEN label IS NULL THEN NULL ELSE who END;
    END IF;
    RETURN NEW;
END $$;

-- Reprise de l'existant : statuts posés par une personne encore en place…
UPDATE findings f
   SET human_label = CASE WHEN f.status = 'false-positive' THEN 'false-positive' ELSE 'real' END,
       human_label_at = COALESCE(f.status_at, f.updated_at), human_label_by = f.status_by
  FROM users u
 WHERE u.id = f.status_by AND u.kind = 'human' AND f.triage_rule_id IS NULL
   AND f.status IN ('confirmed', 'accepted', 'false-positive');
UPDATE findings f SET human_label = 'real', human_label_at = COALESCE(f.secret_state_at, f.updated_at), human_label_by = f.secret_state_by
  FROM users u
 WHERE u.id = f.secret_state_by AND u.kind = 'human' AND f.secret_state = 'revoked' AND f.human_label IS NULL;
-- … puis les résultats corrigés depuis, d'après le journal d'audit.
UPDATE findings f SET human_label = CASE a.verdict WHEN 'confirmed' THEN 'real' ELSE 'false-positive' END, human_label_at = a.occurred_at, human_label_by = a.actor_user_id
  FROM (SELECT DISTINCT ON (l.target_id) l.target_id, l.details->>'to' AS verdict, l.occurred_at, l.actor_user_id
          FROM audit_log l JOIN users u ON u.id = l.actor_user_id AND u.kind = 'human'
         WHERE l.action = 'finding.status' AND l.outcome = 'success' AND l.target_type = 'finding'
         ORDER BY l.target_id, l.occurred_at DESC, l.id DESC) a
 WHERE a.target_id = f.id::text AND a.verdict IN ('confirmed', 'false-positive') AND f.status = 'fixed' AND f.human_label IS NULL;

CREATE TRIGGER findings_human_label BEFORE UPDATE OF status, status_by, status_at, secret_state, ai_confirmed_by ON findings
    FOR EACH ROW EXECUTE FUNCTION findings_human_label();
CREATE INDEX findings_human_label_idx ON findings (tool, rule_id) WHERE human_label IS NOT NULL;

-- Règle d'outil mise de côté : ses résultats quittent « À corriger » (jamais un
-- critique, un secret, un exploité, un malveillant ni un bloquant). Datée,
-- motivée, réversible ; le verdict ne la lit pas.
CREATE TABLE rule_demotions (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id  uuid REFERENCES projects (id) ON DELETE CASCADE,
    tool        text NOT NULL CHECK (length(tool) BETWEEN 1 AND 64),
    rule_id     text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 255),
    reason      text NOT NULL CHECK (length(reason) BETWEEN 3 AND 2000),
    expires_on  date NOT NULL,
    created_by  bigint REFERENCES users (id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    revoked_by  bigint REFERENCES users (id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX rule_demotions_open ON rule_demotions (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid), tool, rule_id)
    WHERE revoked_at IS NULL;
