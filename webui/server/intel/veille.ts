// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.0 (docs/VEILLE.md) : import des exports de veille publiés par le helper,
// sur le modèle d'EPSS et KEV (intel/import.ts, contrat 17) :
// - osv-db.jsonl.gz (W1, W15) : changements des avis OSV des 7 derniers jours
//   (nouveaux, modifiés, retirés), liste des avis retirés de la base active et
//   fonctions vulnérables que les avis nomment (Q5, état complet) ;
// - eol.jsonl.gz (W8) : fins de vie des produits (endoflife.date).
// Un fichier inchangé (taille, date) n'est pas relu ; un fichier refusé est
// mémorisé et n'est relu qu'une fois remplacé. Un feed désinstallé (absent de
// l'état publié et sans export) efface ce qu'il avait apporté. La console ne
// lit jamais /var/lib/scanoria/feeds/.

import { lstat } from 'node:fs/promises'
import { join } from 'node:path'
import type pg from 'pg'
import { z } from 'zod'
import { CALL_SOURCES } from '#shared/vulnerable-call'
import type { Queryable } from '../utils/db'
import { readModulesState } from '../utils/catalog'
import { feedsExportDir, intelTransaction, IntelImportError, readImportState, scanExport, writeImportState, type ImportState } from './import'
import { basePurl } from '../sbom/ingest'

export const VEILLE_FEEDS = ['osv-db', 'eol'] as const
export type VeilleFeed = (typeof VEILLE_FEEDS)[number]
const MAX_LINE = 64 * 1024
const BATCH = 2000
/** Historique des avis gardé (fiche résultat, W15). */
export const EVENTS_RETENTION_DAYS = 400

const ADVISORY_ID = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/)
// Texte sans caractère de contrôle (noms d'écosystème et de paquet tels qu'OSV les écrit).
// eslint-disable-next-line no-control-regex
const PRINTABLE = /^[^\x00-\x1f\x7f]+$/
const ECOSYSTEM = z.string().min(1).max(64).regex(PRINTABLE)
const STAMP = z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/).refine(s => !Number.isNaN(Date.parse(s)))
const PACKAGE = z.string().min(1).max(512).regex(PRINTABLE)
const DAY = z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/).refine(d => !Number.isNaN(Date.parse(`${d}T00:00:00Z`)) && new Date(`${d}T00:00:00Z`).toISOString().startsWith(d))

const OSV_LINE = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('meta'), generated_at: STAMP, baseline: z.boolean(), truncated: z.boolean(), window_days: z.number().int().min(1).max(60) }),
  z.object({
    kind: z.literal('change'), seen: STAMP, eco: ECOSYSTEM, id: ADVISORY_ID,
    change: z.enum(['new', 'modified', 'withdrawn', 'removed']),
    modified: STAMP.nullable(), withdrawn: STAMP.nullable(),
    aliases: z.array(ADVISORY_ID).max(20), packages: z.array(PACKAGE).max(50),
  }),
  z.object({ kind: z.literal('withdrawn'), eco: ECOSYSTEM, id: ADVISORY_ID, withdrawn: STAMP, aliases: z.array(ADVISORY_ID).max(20) }),
  z.object({
    kind: z.literal('functions'), eco: ECOSYSTEM, id: ADVISORY_ID, aliases: z.array(ADVISORY_ID).max(20), source: z.enum(CALL_SOURCES),
    list: z.array(z.object({ package: PACKAGE, path: z.string().max(300).regex(/^[\w.~/-]*$/), names: z.array(z.string().max(600).regex(/^[\w$]+(?:(?:\.|#|::)[\w$]+)*$/)).max(300) })).min(1).max(300),
  }),
])
export type OsvLine = z.infer<typeof OSV_LINE>

const CYCLE = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._+ -]{0,63}$/)
const EOL_LINE = z.object({
  product: z.string().regex(/^[a-z0-9][a-z0-9._+-]{0,99}$/),
  label: z.string().min(1).max(200),
  category: z.string().max(100).nullable(),
  purls: z.array(z.string().regex(/^pkg:[a-z][a-z0-9.+-]{0,31}\/\S{1,480}$/)).max(60),
  cpes: z.array(z.string().regex(/^cpe:(2\.3:|\/)\S{1,480}$/)).max(60),
  releases: z.array(z.object({
    cycle: CYCLE, label: z.string().min(1).max(200), eol_from: DAY.nullable(),
    is_eol: z.boolean().nullable(), is_maintained: z.boolean().nullable(), lts: z.boolean(), latest: CYCLE.nullable(),
  })).min(1).max(400),
})
export type EolLine = z.infer<typeof EOL_LINE>

export class VeilleImportError extends Error {
  constructor(public code: 'not-regular' | 'too-large' | 'unreadable' | 'too-many-lines' | 'no-meta') {
    super(code)
  }
}

/** Lit un export jsonl.gz borné ; chaque ligne valide passe à onLine, les autres sont comptées. */
export async function readJsonlGz<T>(file: string, schema: z.ZodType<T>, onLine: (row: T) => void): Promise<{ skipped: number, sha256: string }> {
  try {
    const r = await scanExport(schema, file, onLine, MAX_LINE)
    return { skipped: r.skipped, sha256: r.sha256 }
  }
  catch (err) {
    if (err instanceof IntelImportError) throw new VeilleImportError(err.code)
    throw err
  }
}

/** Clé d'appliance_settings (minuscules, chiffres et « _ » seulement) : intel.import_osv_db, intel.import_eol. */
export const veilleSettingKey = (feed: VeilleFeed) => `intel.import_${feed.replace(/-/g, '_')}`

const readState = (db: Queryable, feed: VeilleFeed) => readImportState(db, veilleSettingKey(feed))
const writeState = (db: Queryable, feed: VeilleFeed, st: ImportState | null) => writeImportState(db, veilleSettingKey(feed), st)

type Db = pg.Pool | Queryable

const inTransaction = <T>(db: Db, fn: (q: Queryable) => Promise<T>) => intelTransaction(db, fn, 'veille_import')

function chunks<T>(list: T[], size = BATCH): T[][] {
  const out: T[][] = []
  for (let i = 0; i < list.length; i += size) out.push(list.slice(i, i + size))
  return out
}

/** W1, W15 : événements nouveaux insérés (idempotent) et liste des avis retirés remplacée. */
export async function applyOsvExport(db: Db, lines: OsvLine[], now = new Date()): Promise<{ events: number, withdrawn: number }> {
  if (!lines.some(l => l.kind === 'meta')) throw new VeilleImportError('no-meta')
  const changes = lines.filter((l): l is Extract<OsvLine, { kind: 'change' }> => l.kind === 'change')
  const withdrawn = new Map<string, Extract<OsvLine, { kind: 'withdrawn' }>>()
  for (const l of lines) if (l.kind === 'withdrawn') withdrawn.set(`${l.eco}\u0000${l.id}`, l)
  const functions = new Map<string, Extract<OsvLine, { kind: 'functions' }>>()
  for (const l of lines) if (l.kind === 'functions') functions.set(`${l.eco}\u0000${l.id}`, l)
  return inTransaction(db, async (q) => {
    await q.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['scanoria.intel.osv-db'])
    let events = 0
    for (const part of chunks(changes)) {
      const r = await q.query(
        `INSERT INTO advisory_events (source, advisory_id, ecosystem, change, modified_at, withdrawn_at, aliases, packages, seen_at)
         SELECT 'osv', x.id, x.eco, x.change, x.modified::timestamptz, x.withdrawn::timestamptz,
                ARRAY(SELECT jsonb_array_elements_text(x.aliases)), ARRAY(SELECT jsonb_array_elements_text(x.packages)), x.seen::timestamptz
           FROM jsonb_to_recordset($1::jsonb) AS x(id text, eco text, change text, modified text, withdrawn text, aliases jsonb, packages jsonb, seen text)
         ON CONFLICT DO NOTHING`, [JSON.stringify(part)])
      events += r.rowCount ?? 0
    }
    await q.query(`DELETE FROM advisories_withdrawn WHERE source = 'osv'`)
    for (const part of chunks([...withdrawn.values()])) {
      await q.query(
        `INSERT INTO advisories_withdrawn (source, advisory_id, ecosystem, withdrawn_at, aliases)
         SELECT 'osv', x.id, x.eco, x.withdrawn::timestamptz, ARRAY(SELECT jsonb_array_elements_text(x.aliases))
           FROM jsonb_to_recordset($1::jsonb) AS x(id text, eco text, withdrawn text, aliases jsonb)`, [JSON.stringify(part)])
    }
    await q.query('DELETE FROM advisory_functions')
    for (const part of chunks([...functions.values()])) {
      await q.query(
        `INSERT INTO advisory_functions (ecosystem, advisory_id, aliases, source, functions)
         SELECT x.eco, x.id, ARRAY(SELECT jsonb_array_elements_text(x.aliases)), x.source, x.list
           FROM jsonb_to_recordset($1::jsonb) AS x(eco text, id text, aliases jsonb, source text, list jsonb)`, [JSON.stringify(part)])
    }
    await q.query(`DELETE FROM advisory_events WHERE imported_at < $1::timestamptz - make_interval(days => $2)`, [now.toISOString(), EVENTS_RETENTION_DAYS])
    return { events, withdrawn: withdrawn.size }
  })
}

/**
 * Purls d'un produit ramenés à leur forme de base (basePurl), dédupliqués : la
 * table se compare alors directement aux composants des SBOM (W8).
 */
export function eolBasePurls(purls: string[]): string[] {
  return [...new Set(purls.map(basePurl).filter((p): p is string => p !== null))].sort((a, b) => a.localeCompare(b))
}

/** W8 : fins de vie remplacées par celles de l'export. */
export async function applyEolExport(db: Db, input: EolLine[]): Promise<{ products: number }> {
  const rows = input.map(r => ({ ...r, purls: eolBasePurls(r.purls) }))
  return inTransaction(db, async (q) => {
    await q.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['scanoria.intel.eol'])
    await q.query('DELETE FROM eol_products')
    for (const part of chunks(rows, 500)) {
      await q.query(
        `INSERT INTO eol_products (product, label, category, purls, cpes, releases)
         SELECT x.product, x.label, x.category, ARRAY(SELECT jsonb_array_elements_text(x.purls)),
                ARRAY(SELECT jsonb_array_elements_text(x.cpes)), x.releases
           FROM jsonb_to_recordset($1::jsonb) AS x(product text, label text, category text, purls jsonb, cpes jsonb, releases jsonb)
         ON CONFLICT (product) DO NOTHING`, [JSON.stringify(part)])
    }
    return { products: rows.length }
  })
}

async function clearFeed(db: Db, feed: VeilleFeed): Promise<void> {
  await inTransaction(db, async (q) => {
    if (feed === 'eol') await q.query('DELETE FROM eol_products')
    else {
      await q.query(`DELETE FROM advisories_withdrawn WHERE source = 'osv'`)
      await q.query('DELETE FROM advisory_functions')
    }
  })
}

export interface VeilleOutcome {
  feed: VeilleFeed
  action: 'imported' | 'unchanged' | 'cleared' | 'absent' | 'error'
  rows?: number
  events?: number
  skipped?: number
  error?: string
}

/** Importe chaque export de veille nouveau ; appelé avec syncIntel (environ chaque minute). */
export async function syncVeille(db: Db, opts: { modulesStateFile: string, exportDir?: string, now?: Date }): Promise<VeilleOutcome[]> {
  const dir = opts.exportDir ?? feedsExportDir()
  const now = opts.now ?? new Date()
  const state = await readModulesState(opts.modulesStateFile)
  const out: VeilleOutcome[] = []
  for (const feed of VEILLE_FEEDS) {
    const file = join(dir, `${feed}.jsonl.gz`)
    const prev = await readState(db, feed)
    const published = state.feeds.find(f => f.id === feed)
    const st = await lstat(file).catch(() => null)
    if (!st) {
      if (prev && state.available && !published) {
        await clearFeed(db, feed)
        await writeState(db, feed, null)
        out.push({ feed, action: 'cleared' })
      }
      else {
        out.push({ feed, action: 'absent' })
      }
      continue
    }
    const mtime = Math.trunc(st.mtimeMs)
    const failedSame = prev?.failed?.size === st.size && prev.failed.mtime_ms === mtime
    if (prev && ((prev.size === st.size && prev.mtime_ms === mtime) || failedSame)) {
      out.push(failedSame ? { feed, action: 'error', error: prev.failed!.error } : { feed, action: 'unchanged' })
      continue
    }
    try {
      let rows = 0
      let events: number | undefined
      let read: { skipped: number, sha256: string }
      if (feed === 'osv-db') {
        const lines: OsvLine[] = []
        read = await readJsonlGz(file, OSV_LINE, l => lines.push(l))
        if (prev && prev.sha256 === read.sha256) {
          await writeState(db, feed, { ...prev, failed: null, size: st.size, mtime_ms: mtime })
          out.push({ feed, action: 'unchanged' })
          continue
        }
        const r = await applyOsvExport(db, lines, now)
        rows = lines.length
        events = r.events
      }
      else {
        const list: EolLine[] = []
        read = await readJsonlGz(file, EOL_LINE, l => list.push(l))
        if (prev && prev.sha256 === read.sha256) {
          await writeState(db, feed, { ...prev, failed: null, size: st.size, mtime_ms: mtime })
          out.push({ feed, action: 'unchanged' })
          continue
        }
        rows = (await applyEolExport(db, list)).products
      }
      await writeState(db, feed, {
        failed: null, size: st.size, mtime_ms: mtime, sha256: read.sha256, rows, skipped: read.skipped,
        imported_at: now.toISOString(), source_updated_at: published?.updated_at ?? null,
      })
      out.push({ feed, action: 'imported', rows, skipped: read.skipped, ...(events === undefined ? {} : { events }) })
    }
    catch (err) {
      const error = err instanceof VeilleImportError ? err.code : (err as Error).message
      await writeState(db, feed, { ...(prev ?? { size: 0, mtime_ms: 0, sha256: '', rows: 0, skipped: 0, imported_at: '', source_updated_at: null }), failed: { size: st.size, mtime_ms: mtime, error: error.slice(0, 200) } })
      out.push({ feed, action: 'error', error })
    }
  }
  return out
}
