// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.3 (docs/VEILLE.md, W5, W3) : import des exports du CERT-FR (feed cert-fr)
// et du NVD (feed nvd-cpe), sur le modèle des sources de la 1.3.1 (watch.ts) :
// export publié par le helper dans feeds-export/, lu en flux et contrôlé ligne
// par ligne, refusé si la plupart des lignes sont invalides (les valeurs
// précédentes restent), effacé quand le feed est désinstallé.
//
// - CERT-FR : table certfr_publications remplacée ; résumé par CVE recalculé
//   dans vuln_intel.certfr ({refs, count, alert, alert_open, first}). Une alerte
//   compte comme une exploitation avérée (EXPLOITED_SQL).
// - NVD : tables nvd_cves et nvd_cpe_matches, réécrites seulement pour les CVE
//   dont la date de modification change (l'export complet compte environ
//   250 000 CVE) ; une CVE absente de l'export (rejetée, sans CPE) est retirée.

import { join } from 'node:path'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { readModulesState } from '../utils/catalog'
import { EMPTY_INTEL_ROW, feedsExportDir, intelTransaction, readImportState, scanExport } from './import'
import { syncExport, WatchImportError, type Db, type ExportOutcome } from './watch'

export const ADVISORY_FEEDS = ['cert-fr', 'nvd-cpe'] as const
export type AdvisoryFeed = (typeof ADVISORY_FEEDS)[number]
export const advisorySettingKey = (feed: AdvisoryFeed) => `intel.import_${feed.replace(/-/g, '_')}`

const CVE = z.string().regex(/^CVE-[0-9]{4}-[0-9]{4,12}$/)
const DAY = z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/).refine(d => !Number.isNaN(Date.parse(`${d}T00:00:00Z`)) && new Date(`${d}T00:00:00Z`).toISOString().startsWith(d))
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/
const TEXT = (max: number) => z.string().min(1).max(max).refine(s => !CONTROL_RE.test(s))
const CPE_NAME = z.string().regex(/^\S{1,100}$/).refine(s => !CONTROL_RE.test(s))
const CPE_VERSION = z.string().regex(/^\S{1,64}$/).refine(s => !CONTROL_RE.test(s))

const CertfrLine = z.object({
  ref: z.string().regex(/^CERTFR-20[0-9]{2}-(AVI|ALE)-[0-9]{1,5}$/),
  kind: z.enum(['avis', 'alerte']),
  title: TEXT(300),
  first: DAY,
  revised: DAY,
  closed: DAY.optional(),
  cves: z.array(CVE).max(1000),
  products: z.array(z.object({ product: TEXT(200), vendor: TEXT(100).optional() })).max(100),
}).refine(r => (r.kind === 'alerte') === r.ref.includes('-ALE-') && (r.closed === undefined || r.kind === 'alerte'))
type CertfrLine = z.infer<typeof CertfrLine>

const NvdMatch = z.object({
  p: z.enum(['a', 'o', 'h']),
  v: CPE_NAME,
  n: CPE_NAME,
  ver: CPE_VERSION.optional(),
  si: CPE_VERSION.optional(),
  se: CPE_VERSION.optional(),
  ei: CPE_VERSION.optional(),
  ee: CPE_VERSION.optional(),
  // Produit dont des critères dépassaient la limite du helper : version non vérifiable.
  u: z.literal(true).optional(),
})
const NvdLine = z.object({
  vuln_id: CVE,
  lm: z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$/),
  status: z.enum(['received', 'awaiting', 'undergoing', 'analyzed', 'modified', 'deferred']),
  cvss: z.number().min(0).max(10).optional(),
  cvss_version: z.enum(['2.0', '3.0', '3.1', '4.0']).optional(),
  truncated: z.literal(true).optional(),
  m: z.array(NvdMatch).min(1).max(600),
})
type NvdLine = z.infer<typeof NvdLine>

const BATCH = 2000
/** Critères CPE au plus par lot d'écriture (une CVE en porte jusqu'à 600). */
const MATCH_BATCH = 20000
const MAX_LINE = 65536

type Result = { rows: number, skipped: number, changed: number, cleared: number }

/** Résumé par CVE dans vuln_intel.certfr, recalculé depuis certfr_publications. */
async function refreshCertfrIntel(q: Queryable): Promise<void> {
  await q.query(
    `WITH agg AS (
       SELECT c AS vuln_id, jsonb_build_object(
                'refs', to_jsonb((array_agg(p.ref ORDER BY p.revised_on DESC, p.ref))[1:5]),
                'count', count(*),
                'alert', (array_agg(p.ref ORDER BY p.revised_on DESC, p.ref) FILTER (WHERE p.kind = 'alerte'))[1],
                'alert_open', COALESCE(bool_or(p.kind = 'alerte' AND p.closed_on IS NULL), false),
                'first', to_char(min(p.first_on), 'YYYY-MM-DD')) AS doc
         FROM certfr_publications p, unnest(p.cves) AS c GROUP BY c)
     INSERT INTO vuln_intel AS v (vuln_id, certfr) SELECT vuln_id, doc FROM agg
     ON CONFLICT (vuln_id) DO UPDATE SET certfr = EXCLUDED.certfr, updated_at = now()
      WHERE v.certfr IS DISTINCT FROM EXCLUDED.certfr`,
  )
  await q.query(
    `UPDATE vuln_intel v SET certfr = NULL, updated_at = now()
      WHERE v.certfr IS NOT NULL AND NOT EXISTS (SELECT 1 FROM certfr_publications p WHERE p.cves @> ARRAY[v.vuln_id])`,
  )
  await q.query(`DELETE FROM vuln_intel WHERE ${EMPTY_INTEL_ROW}`)
}

/** W5 : export complet du CERT-FR → certfr_publications et vuln_intel.certfr. */
export async function applyCertfrExport(db: Db, file: string): Promise<Result> {
  return intelTransaction(db, async (q) => {
    await q.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['scanoria.intel.cert-fr'])
    const rows: CertfrLine[] = []
    const read = await scanExport(CertfrLine, file, (row) => {
      rows.push(row)
    }, MAX_LINE)
    if (read.rows === 0 || read.skipped > read.rows) throw new WatchImportError('mostly-invalid')
    let changed = 0
    for (let i = 0; i < rows.length; i += BATCH) {
      const part = rows.slice(i, i + BATCH)
      changed += (await q.query(
        `INSERT INTO certfr_publications AS c (ref, kind, title, first_on, revised_on, closed_on, cves, products)
         SELECT x.ref, x.kind, x.title, x.first::date, x.revised::date, x.closed::date,
                ARRAY(SELECT jsonb_array_elements_text(x.cves)), x.products
           FROM jsonb_to_recordset($1::jsonb) AS x(ref text, kind text, title text, first text, revised text, closed text, cves jsonb, products jsonb)
         ON CONFLICT (ref) DO UPDATE SET kind = EXCLUDED.kind, title = EXCLUDED.title, first_on = EXCLUDED.first_on,
           revised_on = EXCLUDED.revised_on, closed_on = EXCLUDED.closed_on, cves = EXCLUDED.cves, products = EXCLUDED.products
          WHERE (c.kind, c.title, c.first_on, c.revised_on, c.closed_on, c.cves, c.products)
            IS DISTINCT FROM (EXCLUDED.kind, EXCLUDED.title, EXCLUDED.first_on, EXCLUDED.revised_on, EXCLUDED.closed_on, EXCLUDED.cves, EXCLUDED.products)`,
        [JSON.stringify(part.map(r => ({ ...r, closed: r.closed ?? null })))],
      )).rowCount ?? 0
    }
    const cleared = (await q.query('DELETE FROM certfr_publications WHERE NOT (ref = ANY ($1::text[]))', [rows.map(r => r.ref)])).rowCount ?? 0
    await refreshCertfrIntel(q)
    return { rows: read.rows, skipped: read.skipped, changed, cleared }
  }, 'certfr_import')
}

async function writeNvd(q: Queryable, part: NvdLine[]): Promise<void> {
  const ids = part.map(r => r.vuln_id)
  await q.query('DELETE FROM nvd_cves WHERE vuln_id = ANY ($1::text[])', [ids])
  await q.query(
    `INSERT INTO nvd_cves (vuln_id, last_modified, status, cvss, cvss_version, truncated)
     SELECT x.vuln_id, x.lm::timestamp, x.status, x.cvss, x.cvss_version, COALESCE(x.truncated, false)
       FROM jsonb_to_recordset($1::jsonb) AS x(vuln_id text, lm text, status text, cvss real, cvss_version text, truncated boolean)`,
    [JSON.stringify(part.map(({ m: _m, ...r }) => r))],
  )
  const matches = part.flatMap(r => r.m.map(m => ({ vuln_id: r.vuln_id, ...m })))
  await q.query(
    `INSERT INTO nvd_cpe_matches (vuln_id, part, vendor, product, version, start_incl, start_excl, end_incl, end_excl, unknown)
     SELECT x.vuln_id, x.p, lower(x.v), lower(x.n), x.ver, x.si, x.se, x.ei, x.ee, COALESCE(x.u, false)
       FROM jsonb_to_recordset($1::jsonb) AS x(vuln_id text, p text, v text, n text, ver text, si text, se text, ei text, ee text, u boolean)`,
    [JSON.stringify(matches)],
  )
}

/** W3 : export complet du NVD → nvd_cves et nvd_cpe_matches, réécrits pour les seules CVE modifiées. */
export async function applyNvdExport(db: Db, file: string): Promise<Result> {
  return intelTransaction(db, async (q) => {
    await q.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['scanoria.intel.nvd-cpe'])
    const known = new Map<string, string>()
    for (const r of (await q.query<{ vuln_id: string, lm: string }>(
      `SELECT vuln_id, to_char(last_modified, 'YYYY-MM-DD"T"HH24:MI:SS') AS lm FROM nvd_cves`)).rows) known.set(r.vuln_id, r.lm)
    const seen = new Set<string>()
    let batch: NvdLine[] = []
    let batchMatches = 0
    let changed = 0
    const flush = async () => {
      if (!batch.length) return
      const part = batch
      batch = []
      batchMatches = 0
      changed += part.length
      await writeNvd(q, part)
    }
    const read = await scanExport(NvdLine, file, async (row) => {
      if (seen.has(row.vuln_id)) return
      seen.add(row.vuln_id)
      if (known.get(row.vuln_id) === row.lm) return
      batch.push(row)
      batchMatches += row.m.length
      if (batch.length >= BATCH || batchMatches >= MATCH_BATCH) await flush()
    }, MAX_LINE)
    if (read.rows === 0 || read.skipped > read.rows) throw new WatchImportError('mostly-invalid')
    await flush()
    const gone = [...known.keys()].filter(id => !seen.has(id))
    let cleared = 0
    for (let i = 0; i < gone.length; i += BATCH) {
      cleared += (await q.query('DELETE FROM nvd_cves WHERE vuln_id = ANY ($1::text[])', [gone.slice(i, i + BATCH)])).rowCount ?? 0
    }
    return { rows: read.rows, skipped: read.skipped, changed, cleared }
  }, 'nvd_import')
}

export async function clearAdvisories(db: Db, feed: AdvisoryFeed): Promise<number> {
  return intelTransaction(db, async (q) => {
    if (feed === 'nvd-cpe') return (await q.query('DELETE FROM nvd_cves')).rowCount ?? 0
    const n = (await q.query('DELETE FROM certfr_publications')).rowCount ?? 0
    await refreshCertfrIntel(q)
    return n
  }, 'advisory_clear')
}

export type AdvisoryOutcome = ExportOutcome<AdvisoryFeed>

/** Importe chaque export nouveau du CERT-FR et du NVD ; appelé avec syncWatch. */
export async function syncAdvisories(db: Db, opts: { modulesStateFile: string, exportDir?: string, now?: Date }): Promise<AdvisoryOutcome[]> {
  const dir = opts.exportDir ?? feedsExportDir()
  const state = await readModulesState(opts.modulesStateFile)
  const out: AdvisoryOutcome[] = []
  for (const feed of ADVISORY_FEEDS) {
    out.push(await syncExport(db, {
      feed, key: advisorySettingKey(feed), file: join(dir, `${feed}.jsonl.gz`),
      apply: file => (feed === 'cert-fr' ? applyCertfrExport(db, file) : applyNvdExport(db, file)),
      clear: () => clearAdvisories(db, feed),
    }, { available: state.available, published: state.feeds.find(f => f.id === feed), now: opts.now }))
  }
  return out
}

export interface AdvisoryStatus {
  id: AdvisoryFeed
  rows: number | null
  imported_at: string | null
  source_updated_at: string | null
}

export async function advisoryStatus(db: Queryable): Promise<AdvisoryStatus[]> {
  const out: AdvisoryStatus[] = []
  for (const feed of ADVISORY_FEEDS) {
    const st = await readImportState(db, advisorySettingKey(feed))
    out.push({ id: feed, rows: st?.imported_at ? st.rows : null, imported_at: st?.imported_at || null, source_updated_at: st?.imported_at ? st.source_updated_at : null })
  }
  return out
}
