-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- Fil « Diagnostiquer le faible débit des demandes IA » : temps d'un appel IA
-- réussi tels qu'Ollama les rend (attente de prise en charge et chargement du
-- modèle, lecture de l'invite, génération, nombres de jetons) et attente du
-- premier morceau mesurée par Scanoria. Nombres seulement, jamais de contenu.

ALTER TABLE ai_calls ADD COLUMN timings jsonb CHECK (timings IS NULL OR (jsonb_typeof(timings) = 'object' AND length(timings::text) <= 400));
