// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (E, J14) : section « recette » du rapport de release signé (§ 7.3) et
// de la vue de la chaîne (J16). Politique déclarée (modèle d'URL, propriétaire,
// empreinte de l'attestation, administrateur), cible éphémère (nom, URL,
// mode, échéance), analyse DAST (modules et versions exactes, empreintes
// d'image, verdict, résultats par gravité) et issue. Aucun secret de cible
// (l'authentification reste chiffrée, jamais rendue) ; aucun horodatage de
// construction : deux constructions rendent les mêmes octets.

import type { Queryable } from '../utils/db'
import { SEVERITIES, type Severity } from '#shared/analysis'
import { attestationSha256, policyOf, recordedOutcome, type RecetteReason } from './recette'

const TS = (c: string) => `to_char(${c} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

export interface RecetteSection {
  state: 'passed' | 'failed' | 'pending'
  reason: RecetteReason | null
  environment: string
  policy: { url_pattern: string, owner: string, ttl_minutes: number, declared_by: string | null, declared_at: string, attestation_sha256: string } | null
  target: { name: string, url: string, mode: string, kind: string, expires_at: string | null, attested_by: string | null } | null
  dast: {
    scan_id: string
    number: number
    profile: string | null
    status: string
    verdict: string | null
    finished_at: string | null
    modules: { id: string, version: string, image_digest: string | null, status: string }[]
    findings: Record<Severity, number>
  } | null
}

/** Section de recette d'une analyse de release, ou null si elle n'en a pas. */
export async function recetteSection(db: Queryable, scanId: string): Promise<RecetteSection | null> {
  const run = await db.query<{ deployment_id: string, environment: string, config: unknown }>(
    `SELECT d.id::text AS deployment_id, t.environment, t.config FROM deployments d JOIN deploy_targets t ON t.id = d.target_id
      WHERE d.scan_id = $1 AND t.kind = 'cd-trigger' AND t.config ? 'recette' AND d.status <> 'refused'
      ORDER BY t.environment LIMIT 1`, [scanId])
  const r = run.rows[0]
  if (!r) return null
  const outcome = await recordedOutcome(db, scanId)
  const policy = policyOf(r.config)
  const declarer = policy ? await db.query<{ username: string }>('SELECT username FROM users WHERE id = $1', [policy.declared_by]) : null
  const t = await db.query<{ id: string, name: string, url: string, mode: string, kind: string, state: string, expires_at: string | null, attested_by: string | null }>(
    `SELECT x.id::text, x.name, x.url, x.mode, x.kind, x.state, ${TS('x.expires_at')} AS expires_at, u.username AS attested_by
       FROM dast_targets x LEFT JOIN users u ON u.id = x.attested_by
      WHERE x.deployment_id = $1 AND x.created_via = 'recette' ORDER BY x.created_at LIMIT 1`, [r.deployment_id])
  const target = t.rows[0] ?? null
  let dast: RecetteSection['dast'] = null
  if (target) {
    const s = await db.query<{ id: string, number: number, profile: string | null, status: string, verdict: string | null, finished_at: string | null }>(
      `SELECT s.id::text, s.number, COALESCE(s.plan -> 'profile' ->> 'slug', p.slug) AS profile, s.status, s.verdict, ${TS('s.finished_at')} AS finished_at
         FROM scans s LEFT JOIN profiles p ON p.id = s.profile_id
        WHERE s.dast_target_id = $1 AND s.trigger = 'dast' ORDER BY s.queued_at DESC LIMIT 1`, [target.id])
    const ds = s.rows[0]
    if (ds) {
      const mods = await db.query<{ id: string, version: string, image_digest: string | null, status: string }>(
        'SELECT module_id AS id, module_version AS version, image_digest, status FROM scan_modules WHERE scan_id = $1 ORDER BY module_id', [ds.id])
      const counts = Object.fromEntries(SEVERITIES.map(x => [x, 0])) as Record<Severity, number>
      const f = await db.query<{ severity: Severity, n: number }>(
        `SELECT f.severity, count(*)::int AS n FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id WHERE sf.scan_id = $1 GROUP BY 1`, [ds.id])
      for (const x of f.rows) if (x.severity in counts) counts[x.severity] += x.n
      dast = { scan_id: ds.id, number: ds.number, profile: ds.profile, status: ds.status, verdict: ds.verdict, finished_at: ds.finished_at, modules: mods.rows, findings: counts }
    }
  }
  return {
    state: outcome?.state === 'passed' ? 'passed' : outcome ? 'failed' : 'pending',
    reason: outcome?.reason ?? null,
    environment: r.environment,
    policy: policy
      ? { url_pattern: policy.url_pattern, owner: policy.owner, ttl_minutes: policy.ttl_minutes, declared_by: declarer?.rows[0]?.username ?? null, declared_at: policy.declared_at, attestation_sha256: attestationSha256(policy.attestation) }
      : null,
    target: target ? { name: target.name, url: target.url, mode: target.mode, kind: target.kind, expires_at: target.expires_at, attested_by: target.attested_by } : null,
    dast,
  }
}
