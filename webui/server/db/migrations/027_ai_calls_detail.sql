-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- Fil « Plafonner les précalculs d'atteignabilité IA » : détail court d'un
-- appel IA en échec (étape atteinte : connect, tls, request, first-chunk,
-- stream ; code réseau ; statut HTTP ; puis « version: » et le détail de la
-- vérification /api/version). Jamais de contenu. Numéro à confirmer par
-- l'intégrateur (prochaine migration libre).

ALTER TABLE ai_calls ADD COLUMN detail text CHECK (detail IS NULL OR length(detail) <= 200);
