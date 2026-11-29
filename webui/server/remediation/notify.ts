// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.9 (C, contrat 43) : « PR de remédiation ouverte » (F10), une seule fois
// par remédiation (clé de déduplication = son identifiant). Données
// structurées seulement : dépendance et versions (Renovate) ou règle et
// gravité (correctif IA), numéro de PR ; jamais de code ni de diff.
// Ne lève jamais : une notification ne bloque pas la remédiation.

import type { Queryable } from '../utils/db'
import { notify } from '../notify'
import { projectOf } from '../notify/scan'

interface OpenedRow {
  id: string
  source: 'renovate' | 'ai-fix'
  pr_external_id: string | null
  package: { name?: string, from?: string, to?: string, ecosystem?: string } | null
  rule_id: string | null
  severity: string | null
  project_id: string
  slug: string
  name: string
}

export async function notifyRemediationOpened(db: Queryable, remediationId: string): Promise<void> {
  try {
    const r = (await db.query<OpenedRow>(
      `SELECT r.id::text, r.source, r.pr_external_id, r.package, f.rule_id, f.severity, p.id::text AS project_id, p.slug, p.name
         FROM remediations r JOIN projects p ON p.id = r.project_id LEFT JOIN findings f ON f.id = r.finding_id
        WHERE r.id = $1 AND r.state = 'open' AND r.pr_external_id IS NOT NULL`, [remediationId])).rows[0]
    if (!r) return
    const facts: Record<string, string | number | boolean | null> = { source: r.source, pr: Number(r.pr_external_id) || r.pr_external_id }
    if (r.source === 'renovate') Object.assign(facts, { ecosystem: r.package?.ecosystem ?? null, package: r.package?.name ?? null, from: r.package?.from ?? null, to: r.package?.to ?? null })
    else Object.assign(facts, { rule: r.rule_id, severity: r.severity, draft: true })
    await notify(db, {
      event: 'remediation.opened', projectId: r.project_id, dedupKey: `remediation.opened:${r.id}`,
      data: { project: projectOf(r), facts, link: `/projects/${r.project_id}?remediation=${r.id}` },
    })
  }
  catch {
    // contrat 43 : jamais bloquant.
  }
}
