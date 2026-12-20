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
// - CSAF (1.3.4, W6) : tables csaf_documents et csaf_not_affected, réécrites
//   seulement pour les documents dont l'horodatage change ; résumé par CVE
//   dans vuln_intel.csaf ({refs, count, publishers}). Les déclarations « non
//   affecté » d'un éditeur restent une information (F5, J15).

import { join } from 'node:path'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { readModulesState } from '../utils/catalog'
import { vexVersion } from '#shared/veille'
import { EMPTY_INTEL_ROW, feedsExportDir, intelTransaction, readImportState, scanExport } from './import'
import { syncExport, WatchImportError, type Db, type ExportOutcome } from './watch'

export const ADVISORY_FEEDS = ['cert-fr', 'nvd-cpe', 'csaf'] as const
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

export const CSAF_JUSTIFICATIONS = ['component_not_present', 'vulnerable_code_not_present',
  'vulnerable_code_cannot_be_controlled_by_adversary', 'vulnerable_code_not_in_execute_path', 'inline_mitigations_already_exist'] as const
export type CsafJustification = (typeof CSAF_JUSTIFICATIONS)[number]
const HTTPS_URL = z.string().max(2048).regex(/^https:\/\/[A-Za-z0-9._~%!$&'()*+,;=:@/-]+$/)
const PURL_PART = z.string().min(1).max(200).refine(s => !CONTROL_RE.test(s) && !/[\s/?#]/.test(s))
const CsafNa = z.object({
  c: CVE,
  t: z.string().regex(/^[a-z][a-z0-9.+-]{0,31}$/),
  ns: z.string().min(1).max(300).refine(s => !CONTROL_RE.test(s) && !/[\s?#]/.test(s)).nullable().optional(),
  n: PURL_PART,
  v: z.string().regex(/^\S{1,128}$/).refine(s => !CONTROL_RE.test(s)),
  j: z.enum(CSAF_JUSTIFICATIONS).nullable().optional(),
})
const CsafLine = z.object({
  url: HTTPS_URL,
  ts: z.string().min(10).max(40).regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}[0-9T :.+Z-]*$/),
  src: HTTPS_URL.nullable().optional(),
  id: TEXT(100),
  title: TEXT(300),
  pub: TEXT(100),
  ns: TEXT(200),
  rel: DAY,
  cves: z.array(CVE).max(200),
  cpes: z.array(z.string().regex(/^[^\s:]{1,100}:[^\s:]{1,100}$/).refine(s => !CONTROL_RE.test(s))).max(100),
  na: z.array(CsafNa).max(500),
  trunc: z.literal(true).optional(),
})
type CsafLine = z.infer<typeof CsafLine>
/**
 * Ligne refusée mais dont l'adresse est lisible : le document déjà en base est
 * gardé (comme le helper garde la version précédente d'un document illisible)
 * plutôt que retiré comme absent.
 */
const CsafAny = z.union([CsafLine, z.object({ url: HTTPS_URL }).transform(r => ({ url: r.url, invalid: true as const }))])

const BATCH = 2000
/** Documents CSAF au plus par lot d'écriture (un document porte jusqu'à 500 déclarations). */
const CSAF_BATCH = 200
/** Critères CPE au plus par lot d'écriture (une CVE en porte jusqu'à 600). */
const MATCH_BATCH = 20000
const MAX_LINE = 65536
/** Une ligne CSAF va jusqu'à 256 Kio (déclarations « non affecté » comprises), comme dans le helper. */
const MAX_CSAF_LINE = 262144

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

/** Résumé par CVE dans vuln_intel.csaf, recalculé depuis csaf_documents : 5 documents les plus récents, éditeurs. */
async function refreshCsafIntel(q: Queryable): Promise<void> {
  await q.query(
    `WITH agg AS (
       SELECT c AS vuln_id,
              (array_agg(jsonb_build_object('publisher', d.publisher, 'id', d.doc_id, 'url', d.url) ORDER BY d.released_on DESC, d.url))[1:5] AS refs,
              count(*) AS n, (array_agg(DISTINCT d.publisher ORDER BY d.publisher))[1:5] AS publishers
         FROM csaf_documents d, unnest(d.cves) AS c GROUP BY c)
     INSERT INTO vuln_intel AS v (vuln_id, csaf)
     SELECT vuln_id, jsonb_build_object('refs', to_jsonb(refs), 'count', n, 'publishers', to_jsonb(publishers)) FROM agg
     ON CONFLICT (vuln_id) DO UPDATE SET csaf = EXCLUDED.csaf, updated_at = now()
      WHERE v.csaf IS DISTINCT FROM EXCLUDED.csaf`,
  )
  await q.query(
    `UPDATE vuln_intel v SET csaf = NULL, updated_at = now()
      WHERE v.csaf IS NOT NULL AND NOT EXISTS (SELECT 1 FROM csaf_documents d WHERE d.cves @> ARRAY[v.vuln_id])`,
  )
  await q.query(`DELETE FROM vuln_intel WHERE ${EMPTY_INTEL_ROW}`)
}

/** Déclarations « non affecté » d'un document, prêtes à écrire (version sans époque, doublons retirés). */
export function csafStatements(row: Pick<CsafLine, 'url' | 'na'>): { url: string, vuln_id: string, ptype: string, full_name: string, name: string, version: string, justification: string | null, purl: string }[] {
  const out = new Map<string, ReturnType<typeof csafStatements>[number]>()
  for (const x of row.na) {
    const version = vexVersion(x.v)
    if (!version) continue
    // Minuscules ASCII ici pour la déduplication ; PostgreSQL applique lower() à l'écriture,
    // comme au rapprochement (vendorMatchSql), pour les autres lettres.
    const name = x.n.toLowerCase()
    const full = (x.ns ? `${x.ns}/${x.n}` : x.n).toLowerCase()
    const key = `${x.c}\u001f${x.t}\u001f${full}\u001f${version}`
    if (out.has(key) || full.length > 500) continue
    out.set(key, { url: row.url, vuln_id: x.c, ptype: x.t, full_name: full, name, version, justification: x.j ?? null,
      purl: `pkg:${x.t}/${x.ns ? `${x.ns}/` : ''}${x.n}@${x.v}`.slice(0, 800) })
  }
  return [...out.values()]
}

async function writeCsaf(q: Queryable, part: CsafLine[]): Promise<void> {
  await q.query('DELETE FROM csaf_documents WHERE url = ANY ($1::text[])', [part.map(r => r.url)])
  await q.query(
    `INSERT INTO csaf_documents (url, stamp, publisher, namespace, doc_id, title, released_on, cves, cpes, truncated)
     SELECT x.url, x.ts, x.pub, x.ns, x.id, x.title, x.rel::date, ARRAY(SELECT jsonb_array_elements_text(x.cves)),
            ARRAY(SELECT lower(e) FROM jsonb_array_elements_text(x.cpes) AS e), COALESCE(x.trunc, false)
       FROM jsonb_to_recordset($1::jsonb) AS x(url text, ts text, pub text, ns text, id text, title text, rel text, cves jsonb, cpes jsonb, trunc boolean)`,
    [JSON.stringify(part.map(({ na: _na, ...r }) => r))],
  )
  const statements = part.flatMap(r => csafStatements(r))
  if (!statements.length) return
  await q.query(
    `INSERT INTO csaf_not_affected (url, vuln_id, ptype, full_name, name, version, justification, purl)
     SELECT x.url, x.vuln_id, x.ptype, lower(x.full_name), lower(x.name), x.version, x.justification, x.purl
       FROM jsonb_to_recordset($1::jsonb) AS x(url text, vuln_id text, ptype text, full_name text, name text, version text, justification text, purl text)`,
    [JSON.stringify(statements)],
  )
}

/** W6 : export des avis CSAF → csaf_documents et csaf_not_affected, réécrits pour les seuls documents changés. */
export async function applyCsafExport(db: Db, file: string): Promise<Result> {
  return intelTransaction(db, async (q) => {
    await q.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['scanoria.intel.csaf'])
    const known = new Map<string, string>()
    for (const r of (await q.query<{ url: string, stamp: string }>('SELECT url, stamp FROM csaf_documents')).rows) known.set(r.url, r.stamp)
    const seen = new Set<string>()
    let batch: CsafLine[] = []
    let changed = 0
    const flush = async () => {
      if (!batch.length) return
      const part = batch
      batch = []
      changed += part.length
      await writeCsaf(q, part)
    }
    let invalid = 0
    const read = await scanExport(CsafAny, file, async (row) => {
      if ('invalid' in row) {
        invalid++
        seen.add(row.url)
        return
      }
      if (seen.has(row.url)) return
      seen.add(row.url)
      if (known.get(row.url) === row.ts) return
      batch.push(row)
      if (batch.length >= CSAF_BATCH) await flush()
    }, MAX_CSAF_LINE)
    const rows = read.rows - invalid
    const skipped = read.skipped + invalid
    if (rows === 0 || skipped > rows) throw new WatchImportError('mostly-invalid')
    await flush()
    const gone = [...known.keys()].filter(u => !seen.has(u))
    let cleared = 0
    for (let i = 0; i < gone.length; i += BATCH) {
      cleared += (await q.query('DELETE FROM csaf_documents WHERE url = ANY ($1::text[])', [gone.slice(i, i + BATCH)])).rowCount ?? 0
    }
    if (changed || cleared) await refreshCsafIntel(q)
    return { rows, skipped, changed, cleared }
  }, 'csaf_import')
}

export async function clearAdvisories(db: Db, feed: AdvisoryFeed): Promise<number> {
  return intelTransaction(db, async (q) => {
    if (feed === 'nvd-cpe') return (await q.query('DELETE FROM nvd_cves')).rowCount ?? 0
    if (feed === 'csaf') {
      const n = (await q.query('DELETE FROM csaf_documents')).rowCount ?? 0
      await refreshCsafIntel(q)
      return n
    }
    const n = (await q.query('DELETE FROM certfr_publications')).rowCount ?? 0
    await refreshCertfrIntel(q)
    return n
  }, 'advisory_clear')
}

export type AdvisoryOutcome = ExportOutcome<AdvisoryFeed>

/** Importe chaque export nouveau du CERT-FR, du NVD et des avis CSAF ; appelé avec syncWatch. */
export async function syncAdvisories(db: Db, opts: { modulesStateFile: string, exportDir?: string, now?: Date }): Promise<AdvisoryOutcome[]> {
  const dir = opts.exportDir ?? feedsExportDir()
  const state = await readModulesState(opts.modulesStateFile)
  const out: AdvisoryOutcome[] = []
  for (const feed of ADVISORY_FEEDS) {
    out.push(await syncExport(db, {
      feed, key: advisorySettingKey(feed), file: join(dir, `${feed}.jsonl.gz`),
      apply: file => (feed === 'cert-fr' ? applyCertfrExport(db, file) : feed === 'nvd-cpe' ? applyNvdExport(db, file) : applyCsafExport(db, file)),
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
