-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.1.31 : les résultats de tests masqués depuis la 1.1.26 (analyse de code de
-- gravité moyenne ou moins dans un fichier de tests, hors verdict) sont fermés,
-- et plus seulement masqués : statut « faux positif » posé par l'appliance,
-- marqué auto_closed = 'tests' pour rester consultable (bouton « afficher les
-- tests ») et pour être rouvert si le gate du projet se met à compter les tests.
-- Le rattrapage des résultats existants est fait par la tâche horaire du tri
-- (findings/test-noise.ts), lancée au démarrage de la console : la règle des
-- chemins de tests vit dans le code (isTestPath), pas en SQL figé.
--
-- Toute autre modification du statut (tri d'une personne, règle F4, résultat
-- revu) efface la marque : un résultat rouvert à la main n'est jamais refermé.

ALTER TABLE findings ADD COLUMN auto_closed text CHECK (auto_closed IN ('tests'));

CREATE FUNCTION findings_auto_closed_reset() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.status IS DISTINCT FROM OLD.status OR NEW.status_by IS DISTINCT FROM OLD.status_by) AND NEW.auto_closed IS NOT DISTINCT FROM OLD.auto_closed THEN
    NEW.auto_closed := NULL;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER findings_auto_closed_reset BEFORE UPDATE OF status, status_by ON findings
  FOR EACH ROW WHEN (OLD.auto_closed IS NOT NULL) EXECUTE FUNCTION findings_auto_closed_reset();
