// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Résultats périmés : la vue d'un projet est l'état de sa branche par défaut.
// Un résultat ouvert que la branche par défaut ne contient plus est fermé,
// quelle que soit l'analyse qui l'a vu en dernier :
// - 1.1.32 : une re-corrélation (F3, série « sbom:<ref> ») qui a rejoué le SBOM
//   d'un état ancien contre un avis plus récent ;
// - 1.1.33 : une analyse de release (étiquette, profil release) ou une analyse
//   plus ancienne de la branche par défaut non suivie d'une analyse où son outil
//   a tourné. Avant, la fermeture ne comparait qu'à l'analyse précédente de la
//   même référence : un résultat vu sur l'étiquette v1.2.0 (référence jamais
//   réanalysée) ou avant une analyse où l'outil n'a pas tourné restait ouvert
//   indéfiniment (constat : cross-spawn@7.0.6 alors que le SBOM de main n'a que
//   7.1.2).
//
// Règle, pour chaque résultat ouvert (nouveau, confirmé ou accepté échu) dont la
// dernière analyse est la branche par défaut, une analyse de release ou leur
// re-corrélation (jamais une autre branche ni une PR : leurs résultats suivent
// leur propre série) ; pour une image de registre (H10), seulement les analyses
// de la même image. Les analyses de référence sont les analyses complètes du
// dépôt sur la branche par défaut (déclencheur manuel, planifié, commit,
// webhook, API, registre ; ni PR, ni incrémentale, ni rejeu G11), postérieures
// à l'état vu (pour une re-corrélation : au SBOM rejoué), sans sortie illisible
// ni tronquée de l'outil du résultat ou du module qui produit le SBOM (1.4.9 :
// la sortie tronquée d'un autre outil ne bloque plus la fermeture), et qui ne contiennent pas le résultat :
// - par le SBOM : la plus récente qui a un SBOM ne contient plus le paquet dans
//   cette version, alors que le SBOM de l'état vu le contenait (nom rapproché
//   sans casse ni différence -, _, . ; un nom qu'on ne sait pas rapprocher ne
//   ferme rien par le SBOM) ; elle a commencé après la fin de l'analyse qui l'a
//   vu, et son SBOM est complet (ni repli, ni transitives non résolues, ni
//   nouveau fichier de verrouillage manquant) ;
// - par l'outil : la plus récente où l'outil du résultat a tourné (sortie lue),
//   commencée après la fin de l'analyse qui l'a vu (base au moins aussi
//   récente), ne l'a pas signalé.
// Jamais tant qu'une analyse qui l'a vu n'est pas terminée (une release ou une
// PR en cours garde son verdict). Dans le doute, rien n'est fermé. Une analyse ultérieure qui le retrouve le
// rouvre (« nouveau »), comme pour la fermeture ordinaire.

import type { Queryable } from '../utils/db'

const REPO_TRIGGERS = `('manual', 'schedule', 'commit', 'webhook', 'api', 'registry')`

/** Module qui produit le SBOM, relu par les outils de dépendances (V3). */
const SBOM_MODULE = 'syft'

/** Référence d'analyse « complète » de la branche par défaut (ou de la même image), postérieure à $since. */
function referenceScans(extra: string): string {
  return `SELECT d.id, d.queued_at FROM scans d
            WHERE d.project_id = f.project_id AND (d.status = 'done' OR d.id = $2::uuid)
              AND d.trigger IN ${REPO_TRIGGERS}
              AND d.incremental IS NOT TRUE AND d.pull_request IS NULL
              AND d.registry_image_id IS NOT DISTINCT FROM ls.registry_image_id
              AND (CASE WHEN ls.registry_image_id IS NOT NULL THEN d.ref = ls.base_ref
                        ELSE d.ref IN (pr.default_branch, 'refs/heads/' || pr.default_branch) END)
              AND d.id <> ls.id AND d.id <> ls.seen_id
              AND d.queued_at > ls.seen_queued_at
              AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(
                     CASE WHEN jsonb_typeof(d.coverage->'gaps') = 'array' THEN d.coverage->'gaps' ELSE '[]'::jsonb END) g
                    WHERE g->>'kind' IN ('output-error', 'output-truncated')
                      AND COALESCE(g->>'module', '${SBOM_MODULE}') IN ('${SBOM_MODULE}', f.tool))
              ${extra}
            ORDER BY (d.id = $2::uuid) IS TRUE DESC, d.queued_at DESC LIMIT 1`
}

/**
 * Ferme les résultats périmés ; tous les projets si projectId est null.
 * currentScanId : analyse complète en cours de finalisation (pas encore
 * « done »), comptée comme la plus récente ; null pendant une analyse (V8).
 * Renvoie le nombre fermé.
 */
export async function closeStaleFindings(db: Queryable, projectId: string | null, currentScanId: string | null = null): Promise<number> {
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const r = await db.query(
    `WITH ls AS (
       -- dernière analyse terminée de la branche par défaut, de release ou de leur
       -- re-corrélation qui a vu chaque résultat ouvert (une PR ou une autre branche
       -- qui l'a revu depuis ne compte pas) ; « seen » : l'état réellement vu (pour
       -- une re-corrélation, l'analyse dont le SBOM a été rejoué)
       SELECT f.id AS finding_id, s.id, s.registry_image_id, s.finished_at,
              CASE WHEN s.trigger = 'recorrelate' THEN substring(s.ref FROM 6) ELSE s.ref END AS base_ref,
              COALESCE(src.id, s.id) AS seen_id, COALESCE(src.queued_at, s.queued_at) AS seen_queued_at,
              s.trigger, COALESCE(src.trigger, s.trigger) AS seen_trigger
         FROM findings f
         CROSS JOIN LATERAL (
           SELECT s1.* FROM scan_findings sf1 JOIN scans s1 ON s1.id = sf1.scan_id
            WHERE sf1.finding_id = f.id AND s1.status = 'done' AND s1.pull_request IS NULL
              AND s1.trigger NOT IN ('trial', 'external', 'replay', 'verify', 'remediation', 'dast', 'local')
            ORDER BY s1.queued_at DESC LIMIT 1) s
         LEFT JOIN scans src ON s.trigger = 'recorrelate' AND src.id = s.sbom_source
        WHERE ($1::uuid IS NULL OR f.project_id = $1)
          AND (f.status IN ('new', 'confirmed') OR (f.status = 'accepted' AND f.status_until < current_date))
          -- jamais pendant qu'une analyse qui l'a vu n'est pas terminée (verdict en cours)
          AND NOT EXISTS (SELECT 1 FROM scan_findings sf2 JOIN scans s2 ON s2.id = sf2.scan_id
                           WHERE sf2.finding_id = f.id AND s2.status NOT IN ('done', 'error', 'cancelled')
                             AND s2.id IS DISTINCT FROM $2::uuid)),
     cand AS (
       SELECT f.id, f.tool, regexp_replace(lower(f.package ->> 'name'), '[-_.]+', '-', 'g') AS pkg_name,
              f.package ->> 'version' AS pkg_version, ls.seen_id, bs.id AS sbom_ref, bt.id AS tool_ref,
              bt.queued_at >= ls.finished_at AS tool_after_seen
         FROM ls
         JOIN findings f ON f.id = ls.finding_id
         JOIN projects pr ON pr.id = f.project_id
         LEFT JOIN LATERAL (${referenceScans(`AND EXISTS (SELECT 1 FROM sbom_components x WHERE x.scan_id = d.id)
              -- SBOM complet : ni repli, ni dépendances transitives non résolues, ni
              -- fichier de verrouillage manquant que l'état vu n'avait pas
              AND d.queued_at >= ls.finished_at
              AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(
                     CASE WHEN jsonb_typeof(d.coverage->'gaps') = 'array' THEN d.coverage->'gaps' ELSE '[]'::jsonb END) g
                    WHERE g->>'kind' IN ('sbom-fallback', 'transitive-unresolved')
                       OR (g->>'kind' = 'lockfile-missing' AND NOT EXISTS (
                             SELECT 1 FROM scans sv, jsonb_array_elements(
                               CASE WHEN jsonb_typeof(sv.coverage->'gaps') = 'array' THEN sv.coverage->'gaps' ELSE '[]'::jsonb END) gv
                              WHERE sv.id = ls.seen_id AND gv = g)))`)}) bs ON true
         LEFT JOIN LATERAL (${referenceScans(`AND EXISTS (SELECT 1 FROM scan_modules m WHERE m.scan_id = d.id AND m.module_id = f.tool AND m.status = 'ok')`)}) bt ON true
        WHERE (ls.registry_image_id IS NOT NULL
               OR ls.base_ref IN (pr.default_branch, 'refs/heads/' || pr.default_branch)
               OR ls.seen_trigger = 'release' OR ls.trigger = 'release'))
     UPDATE findings f SET status = 'fixed', status_until = NULL, status_by = NULL, status_at = now(), updated_at = now()
       FROM cand c
      WHERE f.id = c.id AND (
        -- par le SBOM : l'état vu contenait le paquet dans cette version, la référence ne l'a plus
        (c.sbom_ref IS NOT NULL AND c.pkg_name IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM scan_findings sf WHERE sf.scan_id = c.sbom_ref AND sf.finding_id = f.id)
          AND EXISTS (SELECT 1 FROM sbom_components x WHERE x.scan_id = c.seen_id
                        AND regexp_replace(lower(x.name), '[-_.]+', '-', 'g') = c.pkg_name
                        AND x.version IS NOT DISTINCT FROM c.pkg_version)
          AND NOT EXISTS (SELECT 1 FROM sbom_components x WHERE x.scan_id = c.sbom_ref
                            AND regexp_replace(lower(x.name), '[-_.]+', '-', 'g') = c.pkg_name
                            AND x.version IS NOT DISTINCT FROM c.pkg_version))
        OR
        -- par l'outil : il a tourné après l'analyse qui a vu le résultat, sans le signaler
        (c.tool_ref IS NOT NULL AND c.tool_after_seen
          AND NOT EXISTS (SELECT 1 FROM scan_findings sf WHERE sf.scan_id = c.tool_ref AND sf.finding_id = f.id)))`,
    [projectId, currentScanId],
  )
  return r.rowCount ?? 0
}
