// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Journal d'activité d'une analyse (1.1.8). Le runner ajoute au fil de
// l'eau une ligne JSON par étape dans results/<tâche>/activity.jsonl
// (activity.py : prise de la tâche, source, attentes, modules, sorties des
// conteneurs, fin), déjà masquée avec les secrets de l'analyse. Le worker en
// garde une copie par tentative dans scan-logs/<analyse>/activity-<n>.jsonl
// (relance G12, ingestion) : la page de l'analyse relit la tentative en
// cours en direct, puis les copies une fois l'analyse terminée.
//
// Lecture par morceaux (curseur : tentative et position en octets), sans
// rien stocker en base. Même méfiance qu'envers result.json : aucun lien
// suivi, tailles bornées, chaque ligne revalidée par zod et remasquée ; une
// ligne invalide est sautée, la dernière ligne incomplète attend la lecture
// suivante.

import { constants } from 'node:fs'
import { mkdir, open, readdir, rename, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { z } from 'zod'
import { MODULE_ID_RE, UUID_V4_RE } from '#shared/schemas'
import { openContained, resultDir, resultsRoot } from './files'
import { makeRedactor } from './redact'

export const ACTIVITY_FILE = 'activity.jsonl'
export const MAX_ACTIVITY_BYTES = 4 * 1024 * 1024
export const MAX_CHUNK_BYTES = 256 * 1024
const ARCHIVE_RE = /^activity-(\d{1,4})\.jsonl$/

const ISO = z.string().max(40).regex(/^\d{4}-\d{2}-\d{2}T[\d:.]+(Z|[+-]\d{2}:?\d{2})$/)
const scalar = z.union([z.string().max(2000), z.number().finite(), z.boolean(), z.null()])
const value = z.union([scalar, z.array(scalar).max(64)])

const lineSchema = z.object({
  seq: z.number().int().min(1).max(10_000_000),
  ts: ISO,
  lvl: z.enum(['debug', 'info', 'warn', 'error']),
  ev: z.string().regex(/^[a-z][a-z0-9_.-]{0,63}$/),
  mod: z.string().regex(MODULE_ID_RE).optional(),
  text: z.string().max(2100).optional(),
  data: z.record(z.string().regex(/^[a-z][a-z0-9_]{0,31}$/), value).optional(),
})

export type ActivityEvent = z.infer<typeof lineSchema> & { attempt: number }

export interface ActivityChunk {
  events: ActivityEvent[]
  /** Position suivante dans le fichier de cette tentative. */
  next: number
  /** Plus rien à lire pour l'instant dans ce fichier. */
  eof: boolean
}

const archiveDir = (logsDir: string, scanId: string) => join(logsDir, scanId)
const archiveName = (attempt: number) => `activity-${attempt}.jsonl`

/** Tentatives dont le journal a été gardé par le worker, dans l'ordre. */
export async function archivedAttempts(logsDir: string, scanId: string): Promise<number[]> {
  if (!UUID_V4_RE.test(scanId)) return []
  try {
    const names = await readdir(archiveDir(logsDir, scanId))
    return names.map(n => ARCHIVE_RE.exec(n)).filter(m => !!m).map(m => Number(m![1])).sort((a, b) => a - b)
  }
  catch {
    return []
  }
}

/** Masque, valide et étiquette les lignes complètes d'un morceau. */
export function parseActivity(text: string, attempt: number, redact = makeRedactor([]), withOutput = true): ActivityEvent[] {
  const out: ActivityEvent[] = []
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let raw: unknown
    try {
      raw = JSON.parse(line)
    }
    catch {
      continue
    }
    const p = lineSchema.safeParse(raw)
    if (!p.success) continue
    const ev = p.data
    if (ev.text !== undefined) {
      // Sortie d'un conteneur : réservée aux opérateurs, comme les journaux des modules.
      if (!withOutput) continue
      ev.text = redact(ev.text)
    }
    // Adresse interne de la forge : réservée aux opérateurs, comme les sorties.
    if (ev.data && !withOutput) delete ev.data.address
    if (ev.data) {
      for (const [k, v] of Object.entries(ev.data)) {
        if (typeof v === 'string') ev.data[k] = redact(v)
        else if (Array.isArray(v)) ev.data[k] = v.map(x => (typeof x === 'string' ? redact(x) : x))
      }
    }
    out.push({ ...ev, attempt })
  }
  return out
}

async function readChunkFrom(base: string, full: string, offset: number, attempt: number, withOutput: boolean): Promise<ActivityChunk | null> {
  const fh = await openContained(base, full)
  if (fh === undefined) return null
  if (fh === 'not-regular') return { events: [], next: offset, eof: true }
  try {
    const st = await fh.stat()
    if (!st.isFile()) return { events: [], next: offset, eof: true }
    const size = Math.min(st.size, MAX_ACTIVITY_BYTES)
    if (offset >= size) return { events: [], next: offset, eof: true }
    const len = Math.min(MAX_CHUNK_BYTES, size - offset)
    const buf = Buffer.alloc(len)
    const { bytesRead } = await fh.read(buf, 0, len, offset)
    const data = buf.subarray(0, bytesRead)
    // Dernière ligne incomplète (écriture en cours) : relue au prochain appel.
    const nl = data.lastIndexOf(0x0A)
    if (nl < 0) {
      // Ligne plus longue qu'un morceau (impossible pour le runner) : sautée.
      return len === MAX_CHUNK_BYTES ? { events: [], next: offset + bytesRead, eof: false } : { events: [], next: offset, eof: true }
    }
    const used = data.subarray(0, nl + 1)
    const next = offset + used.length
    // eof : tout le fichier a été lu (une ligne incomplète éventuelle attend la lecture suivante).
    return { events: parseActivity(used.toString('utf8'), attempt, makeRedactor([]), withOutput), next, eof: offset + bytesRead >= size }
  }
  finally {
    await fh.close()
  }
}

/**
 * Morceau du journal d'une tentative : la copie gardée par le worker si elle
 * existe, sinon le fichier du runner de la tâche en cours (jobId).
 */
export async function readActivity(
  opts: { scansDir: string, logsDir: string, scanId: string, jobId: string | null, attempt: number, offset: number, withOutput: boolean },
): Promise<ActivityChunk | null> {
  const { scansDir, logsDir, scanId, jobId, attempt, offset, withOutput } = opts
  if (!UUID_V4_RE.test(scanId) || !Number.isInteger(attempt) || attempt < 1 || !Number.isInteger(offset) || offset < 0) return null
  const archived = await readChunkFrom(archiveDir(logsDir, scanId), join(archiveDir(logsDir, scanId), archiveName(attempt)), offset, attempt, withOutput)
  if (archived) return archived
  if (!jobId || !UUID_V4_RE.test(jobId)) return null
  return readChunkFrom(resultsRoot(scansDir), join(resultDir(scansDir, jobId), ACTIVITY_FILE), offset, attempt, withOutput)
}

/**
 * Copie du journal d'une tâche pour sa tentative (worker : relance, échec ou
 * ingestion). Octets copiés tels quels, bornés : les positions lues en direct
 * restent valables, et le masquage est repassé à chaque lecture.
 */
export async function copyActivity(scansDir: string, jobId: string, logsDir: string, scanId: string, attempt: number): Promise<boolean> {
  if (!UUID_V4_RE.test(jobId) || !UUID_V4_RE.test(scanId) || !Number.isInteger(attempt) || attempt < 1) return false
  const fh = await openContained(resultsRoot(scansDir), join(resultDir(scansDir, jobId), ACTIVITY_FILE))
  if (fh === undefined || fh === 'not-regular') return false
  let data: Buffer
  try {
    const st = await fh.stat()
    if (!st.isFile()) return false
    const size = Math.min(st.size, MAX_ACTIVITY_BYTES)
    data = Buffer.alloc(size)
    const { bytesRead } = await fh.read(data, 0, size, 0)
    data = data.subarray(0, bytesRead)
  }
  finally {
    await fh.close()
  }
  const nl = data.lastIndexOf(0x0A)
  data = data.subarray(0, nl + 1)
  const dir = archiveDir(logsDir, scanId)
  await mkdir(dir, { recursive: true, mode: 0o700 })
  const dest = join(dir, archiveName(attempt))
  const tmp = `${dest}.tmp`
  await rm(tmp, { force: true })
  const out = await open(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  try {
    await out.writeFile(data)
  }
  finally {
    await out.close()
  }
  await rename(tmp, dest)
  return true
}
