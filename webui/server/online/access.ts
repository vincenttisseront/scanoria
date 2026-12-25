// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T1 (1.6.0) : accès d'un module DAST à l'application, écrit à l'ingestion de
// sa sortie. Une analyse sans cible DAST n'en a pas : un module d'un autre
// type ne peut pas en déclarer un.

import type { Queryable } from '../utils/db'
import type { OnlineAccess } from '#shared/online'
import type { FactKind } from '#shared/online-routes'

export async function recordAccess(db: Queryable, scanId: string, moduleId: string, access: OnlineAccess): Promise<void> {
  const { state, ...detail } = access
  await db.query(
    `INSERT INTO dast_access (scan_id, module_id, state, detail)
     SELECT s.id, $2, $3, $4::jsonb FROM scans s WHERE s.id = $1 AND s.dast_target_id IS NOT NULL
     ON CONFLICT (scan_id, module_id) DO UPDATE SET state = EXCLUDED.state, detail = EXCLUDED.detail, created_at = now()`,
    [scanId, moduleId, state, JSON.stringify(detail)])
}

/** 1.6.9 : relevé d'un contrôle en ligne (routes…), déjà borné et validé à la lecture de la sortie. */
export async function recordFacts(db: Queryable, scanId: string, moduleId: string, kind: FactKind, data: object): Promise<void> {
  await db.query(
    `INSERT INTO dast_facts (scan_id, module_id, kind, data)
     SELECT s.id, $2, $3, $4::jsonb FROM scans s WHERE s.id = $1 AND s.dast_target_id IS NOT NULL
     ON CONFLICT (scan_id, module_id, kind) DO UPDATE SET data = EXCLUDED.data, created_at = now()`,
    [scanId, moduleId, kind, JSON.stringify(data)])
}
