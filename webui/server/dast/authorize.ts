// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// authorizeDastScan (0.10, chantier A, contrat 49) : décide si une analyse
// peut viser une cible DAST, et dans quel mode. Appelée à la mise en file
// (enqueueScan) puis à nouveau juste avant la tâche du runner (worker), qui
// relit en plus l'enregistrement root du helper (contrat 50). Règles :
//   - la cible existe, est active, non expirée, et ses adresses sont épinglées ;
//   - une cible rattachée à un projet ne sert qu'à ce projet ;
//   - le mode effectif est passif, sauf si la cible a été passée en actif par
//     une personne admin ET que l'analyse demande le mode actif ;
//   - une application LLM (K9, K10) d'un projet « aucun envoi à l'IA » est
//     refusée : ses sondes passeraient par le relais IA.

import type { Queryable } from '../utils/db'
import { UUID_V4_RE } from '#shared/schemas'
import type { DastMode, DastRefusal } from '#shared/dast'

export type DastAuthorizeInput
  = | { scanId: string }
    | { targetId: string, mode: DastMode, projectId: string }

export interface DastAuthorizedTarget {
  id: string
  name: string
  url: string
  addresses: string[]
  llm_app: boolean
  auth_credential_id: string | null
}

export type DastAuthorization
  = | { ok: true, target: DastAuthorizedTarget, mode: DastMode }
    | { ok: false, reason: DastRefusal }

interface TargetRow {
  id: string
  name: string
  url: string
  state: string
  expired: boolean
  mode: DastMode
  confirmed: boolean
  project_id: string | null
  llm_app: boolean
  addresses: string[]
  auth_credential_id: string | null
}

const TARGET_SQL = `SELECT t.id::text, t.name, t.url, t.state, (t.expires_at IS NOT NULL AND t.expires_at <= now()) AS expired,
    t.mode, (t.active_confirmed_by IS NOT NULL AND t.active_confirmed_at IS NOT NULL) AS confirmed, t.project_id::text,
    t.llm_app, ARRAY(SELECT host(a) FROM unnest(t.addresses) AS a ORDER BY 1) AS addresses, t.auth_credential_id::text
  FROM dast_targets t WHERE t.id = $1`

export async function authorizeDastScan(db: Queryable, input: DastAuthorizeInput): Promise<DastAuthorization> {
  let targetId: string | null
  let requested: DastMode
  let projectId: string
  if ('scanId' in input) {
    if (!UUID_V4_RE.test(input.scanId)) return { ok: false, reason: 'target-missing' }
    const s = await db.query<{ dast_target_id: string | null, dast_mode: DastMode | null, project_id: string }>(
      'SELECT dast_target_id::text, dast_mode, project_id::text FROM scans WHERE id = $1', [input.scanId])
    const scan = s.rows[0]
    if (!scan?.dast_target_id) return { ok: false, reason: 'target-missing' }
    targetId = scan.dast_target_id
    requested = scan.dast_mode ?? 'passive'
    projectId = scan.project_id
  }
  else {
    targetId = input.targetId
    requested = input.mode
    projectId = input.projectId
  }
  if (!targetId || !UUID_V4_RE.test(targetId)) return { ok: false, reason: 'target-missing' }
  const { rows } = await db.query<TargetRow>(TARGET_SQL, [targetId])
  const t = rows[0]
  if (!t || t.state === 'removed') return { ok: false, reason: 'target-missing' }
  if (t.state === 'suspended') return { ok: false, reason: 'target-suspended' }
  if (t.state === 'expired' || t.expired) return { ok: false, reason: 'target-expired' }
  if (t.project_id && t.project_id !== projectId) return { ok: false, reason: 'target-other-project' }
  if (!t.addresses?.length) return { ok: false, reason: 'target-unresolved' }
  if (requested === 'active' && !(t.mode === 'active' && t.confirmed)) return { ok: false, reason: 'mode-not-confirmed' }
  if (t.llm_app) {
    const p = await db.query<{ ai_opt_out: boolean }>('SELECT ai_opt_out FROM projects WHERE id = $1', [projectId])
    if (p.rows[0]?.ai_opt_out !== false) return { ok: false, reason: 'project-no-send' }
  }
  return {
    ok: true,
    mode: requested === 'active' ? 'active' : 'passive',
    target: { id: t.id, name: t.name, url: t.url, addresses: t.addresses, llm_app: t.llm_app, auth_credential_id: t.auth_credential_id },
  }
}
