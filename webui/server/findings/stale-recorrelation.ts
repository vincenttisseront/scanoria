// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.32 : un résultat de dépendance vu pour la dernière fois par une
// re-corrélation (F3, série « sbom:<ref> ») est fermé dès qu'une analyse plus
// récente du dépôt montre que la version signalée n'y est plus.
//
// Avant : la re-corrélation rejouait le SBOM d'une analyse ancienne contre une
// base plus récente et créait le résultat (ex. paquet@ancienne-version, avis
// publié après l'analyse) ; l'analyse suivante du dépôt, sur un verrou corrigé,
// ne le voyait plus, mais ne le fermait jamais : la fermeture compare à
// l'analyse précédente de la même branche, qui ne le contenait pas (l'avis
// n'existait pas encore). Le résultat restait ouvert indéfiniment, pour
// n'importe quel paquet.
//
// Règle, pour chaque résultat ouvert dont la dernière analyse est une
// re-corrélation : on prend la dernière analyse terminée du dépôt sur la même
// branche (et la même image de registre, H10), postérieure au SBOM rejoué.
// - Si le paquet figurait dans le SBOM rejoué (nom rapproché sans casse ni
//   différence -, _, ., version exacte) et que le SBOM de l'analyse récente ne
//   le contient plus dans cette version : corrigé.
// - Sinon (pas de SBOM, nom non rapprochable) : corrigé si cette analyse a
//   commencé après la re-corrélation (base au moins aussi récente) et que son
//   outil y a tourné sans erreur de sortie sans le signaler.
// Dans le doute, rien n'est fermé : un nom qu'on ne sait pas rapprocher ne
// ferme jamais par le SBOM.
// Comme la fermeture ordinaire : seuls les statuts nouveau, confirmé et
// accepté échu passent « corrigé » ; jamais un faux positif ni une exception en
// cours, ni un résultat qu'une analyse du dépôt a vu après la re-corrélation
// (il suit alors la fermeture ordinaire). Une sortie illisible ou tronquée dans
// l'analyse récente ne ferme rien.

import type { Queryable } from '../utils/db'

/**
 * Ferme les résultats de re-corrélation périmés ; tous les projets si projectId
 * est null. currentScanId : analyse complète en cours de finalisation (pas encore
 * « done »), comptée comme la plus récente ; null pendant une analyse (V8). Renvoie le nombre fermé.
 */
export async function closeStaleRecorrelationFindings(db: Queryable, projectId: string | null, currentScanId: string | null = null): Promise<number> {
  const r = await db.query(
    `WITH cand AS (
       SELECT f.id, f.tool, regexp_replace(lower(f.package ->> 'name'), '[-_.]+', '-', 'g') AS pkg_name,
              f.package ->> 'version' AS pkg_version, ld.id AS latest_id, ld.queued_at >= rc.finished_at AS latest_after_rc, src.id AS source_id
         FROM findings f
         JOIN scans rc ON rc.id = f.last_scan_id AND rc.trigger = 'recorrelate'
         JOIN scans src ON src.id = rc.sbom_source
         CROSS JOIN LATERAL (
           SELECT d.id, d.queued_at FROM scans d
            WHERE d.project_id = f.project_id AND (d.status = 'done' OR d.id = $2::uuid)
              -- analyses du dépôt seulement : ni rejeu d'un état ancien (replay), ni
              -- vérification, remédiation, essai, DAST, externe ou re-corrélation
              AND d.trigger IN ('manual', 'schedule', 'commit', 'webhook', 'api', 'release', 'registry')
              -- une analyse de PR ou incrémentale ne voit qu'une partie du dépôt
              AND d.incremental IS NOT TRUE AND d.pull_request IS NULL
              AND d.ref = substring(rc.ref FROM 6)
              AND d.registry_image_id IS NOT DISTINCT FROM rc.registry_image_id
              AND d.id <> src.id
              AND d.queued_at > src.queued_at
            ORDER BY (d.id = $2::uuid) IS TRUE DESC, d.queued_at DESC LIMIT 1) ld
        WHERE ($1::uuid IS NULL OR f.project_id = $1)
          AND (f.status IN ('new', 'confirmed') OR (f.status = 'accepted' AND f.status_until < current_date))
          AND f.package ->> 'name' IS NOT NULL
          AND rc.ref LIKE 'sbom:%'
          AND NOT EXISTS (SELECT 1 FROM scan_findings sf WHERE sf.scan_id = ld.id AND sf.finding_id = f.id))
     UPDATE findings f SET status = 'fixed', status_until = NULL, status_by = NULL, status_at = now(), updated_at = now()
       FROM cand c
      WHERE f.id = c.id AND (
        -- le paquet était bien dans le SBOM rejoué (le nom se rapproche sans ambiguïté)
        -- et le SBOM de l'analyse récente ne le contient plus dans cette version
        (EXISTS (SELECT 1 FROM sbom_components x WHERE x.scan_id = c.source_id
                   AND regexp_replace(lower(x.name), '[-_.]+', '-', 'g') = c.pkg_name
                   AND x.version IS NOT DISTINCT FROM c.pkg_version)
          AND EXISTS (SELECT 1 FROM sbom_components x WHERE x.scan_id = c.latest_id)
          -- SBOM complet : aucune sortie illisible ni tronquée dans l'analyse récente
          AND NOT EXISTS (SELECT 1 FROM scans s, jsonb_array_elements(
                 CASE WHEN jsonb_typeof(s.coverage->'gaps') = 'array' THEN s.coverage->'gaps' ELSE '[]'::jsonb END) g
                WHERE s.id = c.latest_id AND g->>'kind' IN ('output-error', 'output-truncated'))
          AND NOT EXISTS (SELECT 1 FROM sbom_components x
                           WHERE x.scan_id = c.latest_id
                             AND regexp_replace(lower(x.name), '[-_.]+', '-', 'g') = c.pkg_name
                             AND x.version IS NOT DISTINCT FROM c.pkg_version))
        OR
        -- sinon : l'analyse récente est postérieure à la re-corrélation (base au moins
        -- aussi récente) et son outil y a tourné, sortie lue, sans le signaler
        (c.latest_after_rc AND EXISTS (SELECT 1 FROM scan_modules m WHERE m.scan_id = c.latest_id AND m.module_id = c.tool AND m.status = 'ok')
          AND NOT EXISTS (SELECT 1 FROM scans s, jsonb_array_elements(
                 CASE WHEN jsonb_typeof(s.coverage->'gaps') = 'array' THEN s.coverage->'gaps' ELSE '[]'::jsonb END) g
                -- aucune sortie illisible ni tronquée (l'outil peut lire le SBOM partagé, V3)
                WHERE s.id = c.latest_id AND g->>'kind' IN ('output-error', 'output-truncated'))))`,
    [projectId, currentScanId],
  )
  return r.rowCount ?? 0
}
