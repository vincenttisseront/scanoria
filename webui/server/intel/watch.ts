// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.1 (docs/VEILLE.md, W2, W4, W7) : import des sources de la menace réelle,
// sur le modèle d'EPSS et KEV (intel/import.ts, contrat 17). Le helper publie,
// après chaque mise à jour réussie, /var/lib/scanoria/feeds-export/<id>.jsonl.gz
// (une ligne par CVE, triée). Chaque source remplit sa propre colonne jsonb de
// vuln_intel (migration 037) : un import complet remplace la colonne et efface
// ce qui n'y figure plus, sans toucher aux autres sources. L'export est lu en
// flux, par lots, dans la transaction : rien n'est gardé en entier en mémoire.
// Un fichier inchangé (taille, date) n'est pas relu ; un fichier refusé est
// mémorisé et n'est relu qu'une fois remplacé ; un export dont la plupart des
// lignes sont invalides (helper plus récent, fichier tronqué) est refusé et les
// valeurs précédentes restent. Un feed désinstallé efface sa colonne.

import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { lstat } from 'node:fs/promises'
import { join } from 'node:path'
import type pg from 'pg'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { readModulesState } from '../utils/catalog'
import { EMPTY_INTEL_ROW, feedsExportDir, intelTransaction, IntelImportError, MAX_EXPORT_BYTES, readImportState, scanExport, writeImportState, type ImportState } from './import'

export const WATCH_FEEDS = ['cvelist', 'euvd', 'exploitdb', 'metasploit-meta', 'nuclei-cves'] as const
export type WatchFeed = (typeof WATCH_FEEDS)[number]

/** Colonne de vuln_intel de chaque source (liste fermée : jamais interpolée depuis une entrée). */
export const WATCH_COLUMN: Record<WatchFeed, 'cvelist' | 'euvd' | 'exploitdb' | 'metasploit' | 'nuclei'> = {
  'cvelist': 'cvelist',
  'euvd': 'euvd',
  'exploitdb': 'exploitdb',
  'metasploit-meta': 'metasploit',
  'nuclei-cves': 'nuclei',
}

const BATCH = 5000
const CVE = z.string().regex(/^CVE-[0-9]{4}-[0-9]{4,12}$/)
const DAY = z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/).refine(d => !Number.isNaN(Date.parse(`${d}T00:00:00Z`)) && new Date(`${d}T00:00:00Z`).toISOString().startsWith(d))
const TOKEN = z.string().regex(/^[a-z0-9_]{1,32}$/)
const COUNT = z.number().int().min(0).max(1_000_000)

// Champs inconnus ignorés (z.object, pas strictObject) : un helper plus récent qui
// ajoute un champ ne fait pas perdre la source entière.
const LINES = {
  'cvelist': z.object({
    vuln_id: CVE,
    state: z.enum(['published', 'rejected']),
    cvss: z.number().min(0).max(10).optional(),
    cvss_version: z.enum(['2.0', '3.0', '3.1', '4.0']).optional(),
    cvss_vector: z.string().regex(/^[A-Za-z0-9:/._()-]{3,200}$/).nullable().optional(),
    cvss_by: z.enum(['cna', 'adp']).optional(),
    cwe: z.array(z.string().regex(/^CWE-[0-9]{1,6}$/)).max(5).optional(),
    ssvc_exploitation: z.enum(['none', 'poc', 'active']).optional(),
    ssvc_automatable: z.enum(['yes', 'no']).optional(),
    ssvc_impact: z.enum(['partial', 'total']).optional(),
    published: DAY.optional(),
    updated: DAY.optional(),
  }),
  'euvd': z.object({
    vuln_id: CVE,
    euvd_id: z.string().regex(/^EUVD-[0-9]{4}-[0-9]{1,12}$/).optional(),
    euvd_exploited: z.literal(true).optional(),
    euvd_exploited_added: DAY.optional(),
    euvd_sources: z.array(TOKEN).max(5).optional(),
  }),
  'exploitdb': z.object({
    vuln_id: CVE,
    edb: COUNT.min(1),
    edb_verified: COUNT,
    edb_ids: z.array(z.number().int().min(1).max(999_999_999)).max(5),
    edb_types: z.array(TOKEN).max(5),
    edb_first: DAY.optional(),
  }),
  'metasploit-meta': z.object({
    vuln_id: CVE,
    msf_exploit: COUNT,
    msf_other: COUNT,
    msf_rank: z.number().int().refine(r => [0, 100, 200, 300, 400, 500, 600].includes(r)).optional(),
    msf_modules: z.array(z.string().regex(/^[a-z0-9_][a-z0-9_/.-]{0,199}$/)).max(5),
  }),
  'nuclei-cves': z.object({
    vuln_id: CVE,
    nuclei: COUNT.min(1),
    nuclei_templates: z.array(z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}\.ya?ml$/).refine(p => !p.includes('..'))).max(5),
  }),
} as const

export const watchSettingKey = (feed: WatchFeed) => `intel.import_${feed.replace(/-/g, '_')}`

export type Db = pg.Pool | Queryable

export class WatchImportError extends Error {
  constructor(public code: 'mostly-invalid') {
    super(code)
  }
}

export async function sha256File(file: string): Promise<string> {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(file)) hash.update(chunk as Buffer)
  return hash.digest('hex')
}

/**
 * Applique un export complet d'une source : lignes lues en flux vers une table
 * temporaire, puis colonne de la source mise à jour et effacée pour ce qui n'y
 * figure plus. Refusé (rien ne change) si la plupart des lignes sont invalides.
 */
export async function applyWatchExport(db: Db, feed: WatchFeed, file: string): Promise<{ rows: number, skipped: number, changed: number, cleared: number }> {
  const col = WATCH_COLUMN[feed]
  return intelTransaction(db, async (q) => {
    await q.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`scanoria.intel.${feed}`])
    await q.query('CREATE TEMP TABLE IF NOT EXISTS watch_import (vuln_id text PRIMARY KEY, doc jsonb NOT NULL) ON COMMIT DROP')
    await q.query('TRUNCATE watch_import')
    // Un identifiant répété dans un même lot ferait échouer ON CONFLICT : la dernière ligne gagne.
    let batch = new Map<string, string>()
    const flush = async () => {
      if (!batch.size) return
      const part = batch
      batch = new Map()
      await q.query(
        `INSERT INTO watch_import (vuln_id, doc) SELECT * FROM unnest($1::text[], $2::jsonb[])
         ON CONFLICT (vuln_id) DO UPDATE SET doc = EXCLUDED.doc`,
        [[...part.keys()], [...part.values()]],
      )
    }
    const read = await scanExport(LINES[feed] as z.ZodType<{ vuln_id: string }>, file, async (row) => {
      const { vuln_id, ...doc } = row as { vuln_id: string } & Record<string, unknown>
      batch.set(vuln_id, JSON.stringify(doc))
      if (batch.size >= BATCH) await flush()
    })
    await flush()
    if (read.rows === 0 || read.skipped > read.rows) throw new WatchImportError('mostly-invalid')
    const changed = (await q.query(
      `INSERT INTO vuln_intel AS v (vuln_id, ${col}) SELECT vuln_id, doc FROM watch_import
       ON CONFLICT (vuln_id) DO UPDATE SET ${col} = EXCLUDED.${col}, updated_at = now()
        WHERE v.${col} IS DISTINCT FROM EXCLUDED.${col}`,
    )).rowCount ?? 0
    const cleared = await clearMissing(q, col)
    return { rows: read.rows, skipped: read.skipped, changed, cleared }
  }, 'watch_import')
}

async function clearMissing(q: Queryable, col: (typeof WATCH_COLUMN)[WatchFeed]): Promise<number> {
  const cleared = (await q.query(
    `UPDATE vuln_intel v SET ${col} = NULL, updated_at = now()
      WHERE v.${col} IS NOT NULL AND NOT EXISTS (SELECT 1 FROM watch_import i WHERE i.vuln_id = v.vuln_id)`,
  )).rowCount ?? 0
  await q.query(`DELETE FROM vuln_intel WHERE ${EMPTY_INTEL_ROW}`)
  return cleared
}

/** Efface la colonne d'une source retirée (désinstallée). */
export async function clearWatch(db: Db, feed: WatchFeed): Promise<number> {
  return intelTransaction(db, async (q) => {
    await q.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`scanoria.intel.${feed}`])
    await q.query('CREATE TEMP TABLE IF NOT EXISTS watch_import (vuln_id text PRIMARY KEY, doc jsonb NOT NULL) ON COMMIT DROP')
    await q.query('TRUNCATE watch_import')
    return clearMissing(q, WATCH_COLUMN[feed])
  }, 'watch_import')
}

const EMPTY_STATE: ImportState = { size: 0, mtime_ms: 0, sha256: '', rows: 0, skipped: 0, imported_at: '', source_updated_at: null }

/** Import d'un export publié par le helper, commun aux sources de veille (1.3.1, 1.3.3). */
export interface ExportSource<F extends string> {
  feed: F
  key: string
  file: string
  apply: (file: string) => Promise<{ rows: number, skipped: number, changed: number, cleared: number }>
  clear: () => Promise<number>
}

export interface ExportOutcome<F extends string> {
  feed: F
  action: 'imported' | 'unchanged' | 'cleared' | 'absent' | 'error'
  rows?: number
  changed?: number
  cleared?: number
  skipped?: number
  error?: string
}

/**
 * Importe un export nouveau (taille, date puis empreinte), efface la source
 * d'un feed désinstallé, mémorise un export refusé pour ne pas le relire.
 */
export async function syncExport<F extends string>(db: Db, src: ExportSource<F>, ctx: { available: boolean, published: { updated_at?: string | null } | undefined, now?: Date }): Promise<ExportOutcome<F>> {
  const { feed, key, file } = src
  const prev = await readImportState(db as Queryable, key)
  const st = await lstat(file).catch(() => null)
  if (!st) {
    if (prev && ctx.available && !ctx.published) {
      const cleared = await src.clear()
      await writeImportState(db as Queryable, key, null)
      return { feed, action: 'cleared', cleared }
    }
    return { feed, action: 'absent' }
  }
  const mtime = Math.trunc(st.mtimeMs)
  const failedSame = prev?.failed?.size === st.size && prev.failed.mtime_ms === mtime
  if (prev && ((prev.size === st.size && prev.mtime_ms === mtime) || failedSame)) {
    return failedSame ? { feed, action: 'error', error: prev.failed!.error } : { feed, action: 'unchanged' }
  }
  try {
    if (!st.isFile()) throw new IntelImportError('not-regular')
    if (st.size > MAX_EXPORT_BYTES) throw new IntelImportError('too-large')
    const sha256 = await sha256File(file)
    if (prev && prev.sha256 === sha256) {
      await writeImportState(db as Queryable, key, { ...prev, failed: null, size: st.size, mtime_ms: mtime })
      return { feed, action: 'unchanged' }
    }
    const r = await src.apply(file)
    await writeImportState(db as Queryable, key, {
      failed: null, size: st.size, mtime_ms: mtime, sha256, rows: r.rows, skipped: r.skipped,
      imported_at: (ctx.now ?? new Date()).toISOString(), source_updated_at: ctx.published?.updated_at ?? null,
    })
    return { feed, action: 'imported', ...r }
  }
  catch (err) {
    // Fichier refusé : mémorisé, le même fichier n'est pas relu chaque minute ; les
    // valeurs précédentes restent. Autre erreur (base indisponible…) : passagère,
    // le fichier est relu au passage suivant.
    if (err instanceof IntelImportError || err instanceof WatchImportError) {
      await writeImportState(db as Queryable, key, { ...(prev ?? EMPTY_STATE), failed: { size: st.size, mtime_ms: mtime, error: err.code } })
      return { feed, action: 'error', error: err.code }
    }
    return { feed, action: 'error', error: String((err as Error)?.message ?? err).slice(0, 200) }
  }
}

export type WatchOutcome = ExportOutcome<WatchFeed>

/** Importe chaque export de veille nouveau ; appelé avec syncIntel (environ chaque minute). */
export async function syncWatch(db: Db, opts: { modulesStateFile: string, exportDir?: string, now?: Date }): Promise<WatchOutcome[]> {
  const dir = opts.exportDir ?? feedsExportDir()
  const state = await readModulesState(opts.modulesStateFile)
  const out: WatchOutcome[] = []
  for (const feed of WATCH_FEEDS) {
    out.push(await syncExport(db, {
      feed, key: watchSettingKey(feed), file: join(dir, `${feed}.jsonl.gz`),
      apply: file => applyWatchExport(db, feed, file), clear: () => clearWatch(db, feed),
    }, { available: state.available, published: state.feeds.find(f => f.id === feed), now: opts.now }))
  }
  return out
}

export interface WatchStatus {
  id: WatchFeed
  rows: number | null
  imported_at: string | null
  source_updated_at: string | null
}

/** État de l'import de chaque source (fiche résultat : « sources consultées »). */
export async function watchStatus(db: Queryable): Promise<WatchStatus[]> {
  const out: WatchStatus[] = []
  for (const feed of WATCH_FEEDS) {
    const st = await readImportState(db, watchSettingKey(feed))
    out.push({ id: feed, rows: st?.imported_at ? st.rows : null, imported_at: st?.imported_at || null, source_updated_at: st?.imported_at ? st.source_updated_at : null })
  }
  return out
}
