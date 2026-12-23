-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.4.19 : raison pour laquelle la règle d'un outil ne s'applique pas à la ligne
-- qu'elle vise (adresse de boucle locale, capacités réduites…), notée par le
-- runner d'après les sources (sourcecontext.py). Posée par les seules analyses de
-- la branche par défaut ; sert à la vue « À corriger », jamais au verdict.
ALTER TABLE findings ADD COLUMN not_applicable text
    CHECK (not_applicable ~ '^[a-z][a-z0-9-]{0,39}$');
