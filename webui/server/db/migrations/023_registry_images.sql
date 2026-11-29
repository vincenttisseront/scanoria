-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Demande du chantier B (0.10) : analyse des images de registre (H10).
-- Constat : aucune analyse d'image n'existe encore (scans.project_id NOT NULL,
-- projects.source_kind git|archive, aucun champ image). Une image de registre
-- est analysée sous le projet auquel elle est rattachée, sinon sous un projet
-- technique propre à son registre (source_kind 'image', sans dépôt).

-- 1. Projet technique d'un registre : un par registre, sans dépôt Git.
ALTER TABLE projects DROP CONSTRAINT projects_source_kind_check;
ALTER TABLE projects ADD CONSTRAINT projects_source_kind_check
    CHECK (source_kind IN ('git', 'archive', 'image'));
ALTER TABLE projects DROP CONSTRAINT projects_check;   -- (source_kind = 'archive' OR repo_url IS NOT NULL)
ALTER TABLE projects ADD CONSTRAINT projects_repo_required
    CHECK (source_kind IN ('archive', 'image') OR repo_url IS NOT NULL);
ALTER TABLE projects
    ADD COLUMN registry_id uuid UNIQUE REFERENCES registries (id) ON DELETE CASCADE;
ALTER TABLE projects ADD CONSTRAINT projects_registry_image
    CHECK ((source_kind = 'image') = (registry_id IS NOT NULL));

-- 2. Analyse d'une image : l'image visée (par empreinte, registry_images.digest).
ALTER TABLE scans
    ADD COLUMN registry_image_id uuid REFERENCES registry_images (id) ON DELETE SET NULL;
CREATE INDEX scans_registry_image_idx ON scans (registry_image_id) WHERE registry_image_id IS NOT NULL;

-- 3. Profil « conteneur » (§ 5.2 : Trivy image, Grype ; Syft pour le SBOM de
--    l'image, relu par la re-corrélation F3). Le plan ne retient de toute façon
--    que les modules dont scan.inputs contient « image ».
UPDATE profiles SET categories = '{container,sca,sbom}', updated_at = now()
 WHERE slug = 'conteneur' AND builtin;
