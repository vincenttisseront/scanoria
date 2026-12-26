// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Analyse DAST à la demande (0.10, chantier A, § 6.5) : profil « dast » sur
// une cible autorisée, déclencheur « dast » (jamais fusionné). Une personne
// operator lance le mode passif ; le mode actif exige une personne admin et
// une cible déjà confirmée en actif (authorizeDastScan dans enqueueScan).

import type pg from 'pg'
import { writeAudit, type AuditActor } from '../utils/audit'
import { enqueueScan, EnqueueScanError } from '../scans/enqueue'
import { gitRef } from '../scans/contract'
import { DastError, assertHumanRole, getDastTarget } from './targets'
import { installedDastModules } from './readiness'
import type { DastLaunchModule, DastMode } from '#shared/dast'

export const DAST_PROFILE = 'dast'

export interface LaunchInput {
  projectId?: string | null
  ref?: string | null
  mode: DastMode
}

/**
 * 1.6.19 : modules DAST installés qui tournent dans ce mode. Aucun en passif alors que des modules sont installés
 * (agent navigateur seul, Xalgorix…) : l'analyse serait « acceptée » sans rien tester ; elle est refusée avec la raison.
 */
export function runsInMode(modules: DastLaunchModule[], mode: DastMode): boolean {
  return !modules.length || modules.some(m => !m.constraints || m.constraints.modes.includes(mode))
}

export async function launchDastScan(db: pg.Pool, targetId: string, input: LaunchInput, actor: AuditActor,
  modules: () => Promise<DastLaunchModule[]> = installedDastModules): Promise<{ scanId: string, number: number }> {
  const person = await assertHumanRole(db, actor.userId, input.mode === 'active' ? 'admin' : 'operator')
  const target = await getDastTarget(db, targetId)
  if (!target || target.state === 'removed') throw new DastError('E_NOT_FOUND')
  const projectId = target.project_id ?? input.projectId ?? null
  if (!projectId) throw new DastError('E_VALIDATION', 'project-required')
  if (target.project_id && input.projectId && input.projectId !== target.project_id) throw new DastError('E_PRECONDITION', 'target-other-project')
  const p = await db.query<{ default_branch: string | null }>('SELECT default_branch FROM projects WHERE id = $1', [projectId])
  if (!p.rows[0]) throw new DastError('E_NOT_FOUND', 'project')
  const ref = input.ref ?? p.rows[0].default_branch ?? 'main'
  if (!gitRef.safeParse(ref).success) throw new DastError('E_VALIDATION', 'ref')
  if (input.mode === 'passive' && !runsInMode(await modules().catch(() => []), 'passive')) throw new DastError('E_PRECONDITION', 'passive-no-module')
  let res
  try {
    res = await enqueueScan(db, {
      projectId, ref, trigger: 'dast', profileSlug: DAST_PROFILE, requestedBy: person.id,
      dast: { targetId: target.id, mode: input.mode },
    })
  }
  catch (err) {
    if (err instanceof EnqueueScanError) {
      await writeAudit(db, {
        actor, action: 'dast.scan.request', outcome: 'denied', targetType: 'dast-target', targetId: target.id,
        details: { project_id: projectId, mode: input.mode, error: err.code, reason: err.dastReason ?? null },
      })
      if (err.code === 'E_SCAN_PROJECT_NOT_FOUND') throw new DastError('E_NOT_FOUND', 'project')
      throw new DastError('E_PRECONDITION', err.dastReason ?? err.code)
    }
    throw err
  }
  await writeAudit(db, {
    actor, action: 'dast.scan.request', outcome: 'success', targetType: 'scan', targetId: res.scanId,
    details: { target: target.name, target_id: target.id, url: target.url, project_id: projectId, ref, mode: input.mode },
  })
  return { scanId: res.scanId, number: res.number }
}
