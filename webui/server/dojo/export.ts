// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Export des analyses vers DefectDojo (0.10, chantier B, CLAUDE.md § 6.3).
// Automatique dès que le module est installé, sain et actif (principe 8) :
// à la fin d'une analyse terminée, une ligne defectdojo_exports « pending »
// est posée ; le plugin dojo l'envoie (produit par projet, engagement par
// analyse, résumé dédupliqué) avec le jeton « dojo-token » rangé chiffré par
// la mise en service. Relance avec recul exponentiel, 20 essais au plus, puis
// « failed » (relance manuelle possible). L'export ne bloque jamais une
// analyse ni un verdict : rien ici n'est attendu par le worker.
//
// product_id vaut 0 tant que le produit n'est pas connu (la colonne est
// obligatoire) ; le recul se calcule depuis la fin de l'analyse et le nombre
// d'essais, sans horloge supplémentaire.

import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { rootCertificates } from 'node:tls'
import type { Queryable } from '../utils/db'
import { getConfig } from '../utils/config'
import { readModulesState } from '../utils/catalog'
import { decryptSecret } from '../utils/secrets'
import { writeAudit, type AuditActor } from '../utils/audit'
import { DojoClient, DojoError, loopbackTransport, type DojoTransport } from './client'
import { buildReport, MAX_EXPORTED_FINDINGS } from './payload'

export const DOJO_MODULE = 'defectdojo'
export const DOJO_SETTING = 'defectdojo.credential_id'
export const PRODUCT_TYPE = 'Scanoria'
export const MAX_ATTEMPTS = 20
export const EXPORT_BATCH = 5
const BASE_DELAY_MS = 60_000
const MAX_DELAY_MS = 6 * 3600_000
/** Analyses exportées : pas les essais de version (F13) ni les vérifications de correctif (I4). */
export const EXPORTED_TRIGGERS = ['manual', 'schedule', 'commit', 'webhook', 'api', 'release', 'replay', 'recorrelate',
  'external', 'remediation', 'dast', 'registry'] as const

/** Délai avant l'essai n+1 (n essais déjà faits). */
export function backoffMs(attempts: number): number {
  return Math.min(BASE_DELAY_MS * 2 ** Math.max(0, attempts - 1), MAX_DELAY_MS)
}

/** Instant du prochain essai : fin de l'analyse plus la somme des reculs. */
export function nextAttemptAt(finishedAt: Date, attempts: number): number {
  let t = finishedAt.getTime()
  for (let i = 1; i <= attempts; i++) t += backoffMs(i)
  return t
}

// Dernier essai par analyse, dans ce processus : après une relance manuelle ou
// une longue panne, le recul repart de l'essai et non de la fin de l'analyse.
const lastAttempt = new Map<string, number>()

function dueAt(r: { scan_id: string, finished_at: Date, attempts: number }): number {
  const last = lastAttempt.get(r.scan_id)
  const fromFinish = nextAttemptAt(r.finished_at, r.attempts)
  return last === undefined || r.attempts === 0 ? fromFinish : Math.max(fromFinish, last + backoffMs(r.attempts))
}

export interface DojoTarget { base: URL, token: string, transport: DojoTransport }

export interface ModuleView { installed: boolean, active: boolean, exportEnabled: boolean, url: string | null }

/** État du module tel que le helper le publie. */
export async function dojoModule(modulesStateFile = getConfig().modulesStateFile): Promise<ModuleView> {
  const state = await readModulesState(modulesStateFile).catch(() => null)
  const m = state?.modules.find(x => x.id === DOJO_MODULE)
  if (!m) return { installed: false, active: false, exportEnabled: false, url: null }
  const active = m.status === 'healthy' && m.enabled
  return { installed: true, active, exportEnabled: active && m.options.export !== false, url: m.route?.url ?? null }
}

export async function credentialId(db: Queryable): Promise<string | null> {
  const r = await db.query<{ id: string }>(
    `SELECT c.id::text FROM appliance_settings s JOIN credentials c ON c.id::text = s.value #>> '{}'
      WHERE s.key = $1 AND c.kind = 'dojo-token'`, [DOJO_SETTING])
  return r.rows[0]?.id ?? null
}

async function trustedCas(): Promise<string> {
  const internal = await readFile(join(getConfig().publicFilesDir, 'scanoria-ca.crt'), 'utf8').catch(() => '')
  // Certificat importé (AC publique) ou AC interne : les deux sont acceptés.
  return [...rootCertificates, internal.includes('-----BEGIN CERTIFICATE-----') ? internal : ''].filter(Boolean).join('\n')
}

/** Destination de l'export, ou null si l'export n'est pas possible maintenant (module, jeton). */
export async function resolveTarget(db: Queryable, opts: { module?: ModuleView, transport?: DojoTransport } = {}): Promise<DojoTarget | null> {
  const mod = opts.module ?? await dojoModule()
  if (!mod.exportEnabled || !mod.url) return null
  const cid = await credentialId(db)
  if (!cid) return null
  let base: URL
  try {
    base = new URL(mod.url)
  }
  catch {
    return null
  }
  if (base.protocol !== 'https:') return null
  const secret = await decryptSecret(db, cid)
  if (secret.kind !== 'dojo-token' || !/^[0-9a-f]{40}$/.test(secret.value)) return null
  return { base, token: secret.value, transport: opts.transport ?? loopbackTransport(await trustedCas()) }
}

/**
 * Pose l'export d'une analyse terminée (sans effet si le module n'exporte pas,
 * ou si l'analyse est déjà en file). Appelé par le worker après le verdict.
 */
export async function enqueueDojoExport(db: Queryable, scanId: string, opts: { module?: ModuleView } = {}): Promise<boolean> {
  const mod = opts.module ?? await dojoModule()
  if (!mod.exportEnabled) return false
  const r = await db.query(
    `INSERT INTO defectdojo_exports (scan_id, product_id, status)
     SELECT id, 0, 'pending' FROM scans WHERE id = $1 AND status = 'done' AND trigger = ANY($2::text[]) AND dast_cves IS NULL
     ON CONFLICT (scan_id) DO NOTHING`, [scanId, [...EXPORTED_TRIGGERS]])
  return (r.rowCount ?? 0) > 0
}

interface PendingRow {
  scan_id: string
  product_id: string
  engagement_id: string | null
  attempts: number
  finished_at: Date
  number: number
  ref: string
  commit_sha: string | null
  verdict: string | null
  trigger: string
  slug: string
  project_name: string
}

function dateOf(d: Date): string {
  return d.toISOString().slice(0, 10)
}

/** Envoie une analyse ; reprend là où un essai précédent s'est arrêté (produit, engagement, import). */
export async function sendExport(db: Queryable, target: DojoTarget, row: PendingRow): Promise<void> {
  const client = new DojoClient(target.base, target.token, target.transport)
  let product = Number(row.product_id)
  if (!product) {
    const type = await client.ensureProductType(PRODUCT_TYPE)
    product = await client.ensureProduct(row.slug, `Scanoria : ${row.project_name}`.slice(0, 4000), type)
    await db.query('UPDATE defectdojo_exports SET product_id = $2 WHERE scan_id = $1', [row.scan_id, product])
  }
  let engagement = row.engagement_id ? Number(row.engagement_id) : 0
  const date = dateOf(row.finished_at)
  if (engagement && await client.testCount(engagement) > 0) return // import déjà fait, réponse perdue
  const report = await buildReport(db, row.scan_id, date)
  if (!engagement) {
    engagement = await client.createEngagement({
      name: `Scanoria #${row.number}`,
      product,
      date,
      description: (`Scanoria scan #${row.number} (${row.trigger}), verdict ${row.verdict ?? 'none'}, ref ${row.ref}`
        + (report.truncated ? `. Partial export: the ${MAX_EXPORTED_FINDINGS} most severe findings only, see the console for the rest.` : '')).slice(0, 2000),
      commit: row.commit_sha && /^[0-9a-f]{40}$/.test(row.commit_sha) ? row.commit_sha : null,
      branch: row.ref.slice(0, 150),
    })
    await db.query('UPDATE defectdojo_exports SET engagement_id = $2 WHERE scan_id = $1', [row.scan_id, engagement])
  }
  await client.importFindings(engagement, date, Buffer.from(JSON.stringify({ findings: report.findings }), 'utf8'))
}

export function exportErrorCode(e: unknown): string {
  return e instanceof DojoError ? e.code : 'E_DOJO_UNREACHABLE'
}

/** Une passe : les exports dus (recul respecté), EXPORT_BATCH au plus. Ne lève pas pour une analyse. */
export async function exportPass(db: Queryable, opts: { target?: DojoTarget | null, now?: number, log?: (m: string) => void } = {}): Promise<{ sent: number, failed: number }> {
  const target = opts.target === undefined ? await resolveTarget(db) : opts.target
  if (!target) return { sent: 0, failed: 0 }
  const now = opts.now ?? Date.now()
  const { rows } = await db.query<PendingRow>(
    `SELECT e.scan_id::text, e.product_id::text, e.engagement_id::text, e.attempts, s.finished_at, s.number, s.ref,
            s.commit_sha, s.verdict, s.trigger, p.slug, p.name AS project_name
       FROM defectdojo_exports e JOIN scans s ON s.id = e.scan_id JOIN projects p ON p.id = s.project_id
      WHERE e.status = 'pending' AND s.finished_at IS NOT NULL
        -- Condition nécessaire (un seul recul ≤ leur somme) : les exports qui ne sont
        -- pas dus n'occupent pas la fenêtre, même pendant une longue panne.
        AND s.finished_at + make_interval(secs => CASE WHEN e.attempts = 0 THEN 0
              ELSE least($2::float8 * power(2, e.attempts - 1), $3::float8) END) <= to_timestamp($1::float8 / 1000)
      ORDER BY e.attempts, s.finished_at LIMIT 200`, [now, BASE_DELAY_MS / 1000, MAX_DELAY_MS / 1000])
  const due = rows.filter(r => dueAt(r) <= now).slice(0, EXPORT_BATCH)
  let sent = 0
  let failed = 0
  for (const r of due) {
    lastAttempt.set(r.scan_id, now)
    try {
      await sendExport(db, target, r)
      await db.query(
        `UPDATE defectdojo_exports SET status = 'sent', sent_at = now(), attempts = LEAST(attempts + 1, $2), last_error = NULL
          WHERE scan_id = $1`, [r.scan_id, MAX_ATTEMPTS])
      lastAttempt.delete(r.scan_id)
      sent++
    }
    catch (e) {
      const code = exportErrorCode(e)
      await db.query(
        `UPDATE defectdojo_exports SET attempts = attempts + 1, last_error = $2,
                status = CASE WHEN attempts + 1 >= $3 THEN 'failed' ELSE 'pending' END
          WHERE scan_id = $1 AND status = 'pending'`, [r.scan_id, code, MAX_ATTEMPTS])
      opts.log?.(`DefectDojo export of scan ${r.scan_id}: ${e instanceof DojoError ? e.message : code}`)
      failed++
    }
  }
  return { sent, failed }
}

export interface DojoExportView {
  scan_id: string
  scan_number: number
  project_id: string
  project_slug: string
  project_name: string
  status: string
  attempts: number
  last_error: string | null
  product_id: number | null
  engagement_id: number | null
  sent_at: string | null
  finished_at: string | null
}

export async function dojoStatus(db: Queryable, opts: { module?: ModuleView, limit?: number } = {}) {
  const mod = opts.module ?? await dojoModule()
  const counts = await db.query<{ status: string, n: number }>(
    `SELECT status, count(*)::int AS n FROM defectdojo_exports GROUP BY status`)
  const recent = await db.query<DojoExportView>(
    `SELECT e.scan_id::text, s.number AS scan_number, p.id::text AS project_id, p.slug AS project_slug, p.name AS project_name,
            e.status, e.attempts, e.last_error, NULLIF(e.product_id, 0)::int AS product_id, e.engagement_id::int,
            e.sent_at, s.finished_at
       FROM defectdojo_exports e JOIN scans s ON s.id = e.scan_id JOIN projects p ON p.id = s.project_id
      ORDER BY s.finished_at DESC NULLS LAST LIMIT $1`, [Math.min(Math.max(opts.limit ?? 50, 1), 200)])
  const by = Object.fromEntries(counts.rows.map(r => [r.status, r.n]))
  return {
    installed: mod.installed,
    active: mod.active,
    export_enabled: mod.exportEnabled,
    url: mod.url,
    token: (await credentialId(db)) !== null,
    counts: { pending: by.pending ?? 0, sent: by.sent ?? 0, failed: by.failed ?? 0 },
    exports: recent.rows,
  }
}

/** Relance manuelle d'un export abandonné (« failed ») : essais remis à zéro. */
export async function retryExport(db: Queryable, scanId: string, actor: AuditActor): Promise<boolean> {
  const r = await db.query(
    `UPDATE defectdojo_exports SET status = 'pending', attempts = 0, last_error = NULL
      WHERE scan_id = $1 AND status = 'failed' RETURNING scan_id`, [scanId])
  if (!r.rowCount) return false
  await writeAudit(db, { actor, action: 'defectdojo.retry', outcome: 'success', targetType: 'scan', targetId: scanId })
  return true
}
