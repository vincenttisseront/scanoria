// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/components/exposures (viewer) : projets nouvellement touchés par
// une re-corrélation (contrat 16) ; bandeau du tableau de bord.
//
// Un signalement expire de lui-même (1.1.31) : au bout de 48 h (7 jours s'il
// porte un paquet malveillant MAL-, H4), dès qu'une analyse plus récente du
// projet est terminée (elle reprend ces résultats dans sa propre page), ou dès
// qu'aucun des résultats signalés n'est encore ouvert (corrigé ou trié). Les
// résultats eux-mêmes restent dans Résultats et dans la santé globale.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'

/** Durée d'affichage d'un signalement, en heures (malveillant : 7 jours). */
const EXPOSURE_TTL_HOURS = 48
const EXPOSURE_MALICIOUS_TTL_HOURS = 7 * 24

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const r = await getPool().query<{ project_id: string, slug: string, name: string, at: string, details: Record<string, unknown> }>(
    `SELECT DISTINCT ON (a.target_id) a.target_id AS project_id, p.slug, p.name,
            to_char(a.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS at, a.details
       FROM audit_log a JOIN projects p ON p.id::text = a.target_id
      WHERE a.action = 'recorrelation.exposure' AND a.occurred_at > now() - make_interval(hours => $3)
        AND ($1::boolean OR p.archived_at IS NULL)
        AND a.occurred_at > now() - make_interval(hours => CASE
              WHEN jsonb_typeof(a.details -> 'malicious') = 'number' AND a.details -> 'malicious' > '0'::jsonb THEN $3 ELSE $2 END)
        AND NOT EXISTS (SELECT 1 FROM scans s
              WHERE s.project_id = p.id AND s.status = 'done' AND s.trigger NOT IN ('recorrelate', 'local')
                AND s.finished_at > a.occurred_at)
        AND (jsonb_typeof(a.details -> 'finding_ids') IS DISTINCT FROM 'array'
          OR jsonb_array_length(a.details -> 'finding_ids') = 0
          OR EXISTS (SELECT 1 FROM findings f
              WHERE f.project_id = p.id AND f.status IN ('new', 'confirmed')
                AND f.id::text IN (SELECT jsonb_array_elements_text(a.details -> 'finding_ids'))))
      ORDER BY a.target_id, a.occurred_at DESC
      LIMIT 200`, [auth.user.role === 'admin', EXPOSURE_TTL_HOURS, EXPOSURE_MALICIOUS_TTL_HOURS])
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)
  return {
    items: r.rows
      .map(x => ({
        project: { id: x.project_id, slug: x.slug, name: x.name },
        at: x.at,
        scan_id: typeof x.details.scan_id === 'string' ? x.details.scan_id : null,
        count: num(x.details.count), malicious: num(x.details.malicious), kev: num(x.details.kev),
        critical: num(x.details.critical), high: num(x.details.high),
      }))
      .sort((a, b) => b.malicious - a.malicious || b.at.localeCompare(a.at)),
  }
})
