-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.4 (Q4) : portée d'un résultat ({scope, reason, file}) et d'un composant du
-- SBOM. NULL : aucune conclusion, traité comme livré.
ALTER TABLE findings ADD COLUMN scope jsonb
    CHECK (scope IS NULL OR scope->>'scope' IN ('production', 'development', 'not-shipped'));
ALTER TABLE sbom_components ADD COLUMN scope text CHECK (scope IN ('production', 'development'));
