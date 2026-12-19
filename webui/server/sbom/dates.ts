// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H5 : dates de publication des versions (sbom_components.published_at).
// La console, seule à pouvoir déposer une demande au helper, fait le travail
// dans sa boucle d'ingestion (packageDatesTick, toutes les 5 s environ) :
//   1. composants sans date d'une analyse récente : d'abord recopiés depuis un
//      autre SBOM qui connaît déjà la même version (cache en base) ;
//   2. le reste, pour les écosystèmes dont le helper connaît le registre, part
//      dans une demande « package-dates » (lots de 2 000 purl au plus) ;
//   3. au retour de la demande, les dates sont recopiées dans tous les SBOM
//      qui ont ce purl ; ce qui reste inconnu (hors ligne, registre muet) est
//      signalé dans la couverture de l'analyse (G15), sans échec.
// Le worker attend ces dates, pendant un temps borné, avant le verdict d'une
// release (awaitPackageDates), seul cas où la quarantaine bloque.
//
// 1.3.5 (W9) : la même demande rend les signaux des registres (« signals »),
// gardés par purl dans package_signals et relus tous les 7 jours : un
// composant part aussi dans la demande quand ses signaux manquent ou ont plus
// de 7 jours, les dépendances directes d'abord (l'état du dépôt GitHub n'est
// cherché que pour 40 dépôts par demande, dans l'ordre des purl). Sans
// nouvelle analyse, refreshStaleSignals relit ceux des derniers SBOM (un lot
// toutes les 6 heures au plus). Un purl pour lequel le registre n'a rien
// rendu garde une ligne sans signaux (signals NULL) : il n'est redemandé
// qu'une semaine plus tard.
//
// 1.3.8 (paquets obsolètes) : pour les dépendances directes (toutes, quand le
// SBOM ne dit pas lesquelles le sont), la demande porte aussi « latest » = N :
// le helper rend la dernière version stable du paquet des N premiers purl,
// placés en tête du lot. Gardée par purl dans package_latest, relue tous les
// 7 jours comme les signaux ; sert aux résultats scanoria-outdated (outdated.ts).

import type pg from 'pg'
import type { Queryable } from '../utils/db'
import { submitRequest, type Requester } from '../utils/requests'
import { latestSbomScans } from '../scans/recorrelate'
import { cleanRepo, cleanSignals, type RegistrySignals } from '#shared/registry'

/** Types de purl dont le helper connaît le registre (pkgdates.py). */
export const DATED_PURL_TYPES = ['npm', 'pypi', 'cargo', 'golang', 'maven', 'gem', 'nuget', 'composer'] as const
const DATED_SQL = `(c.version IS NOT NULL AND c.purl ~ '^pkg:(${DATED_PURL_TYPES.join('|')})/')`
export const MAX_BATCH = 2000
/** Taille utile d'un lot : la demande entière doit rester sous 128 Kio. */
const MAX_BATCH_BYTES = 100 * 1024
/** Analyses plus anciennes : plus aucune demande (le SBOM n'est plus le dernier). */
const RECENT = `interval '2 days'`
export const SYSTEM_REQUESTER: Requester = { userId: 0, username: 'system' }
export const DATES_GAP_KIND = 'package-dates-unknown'
/** W9 : âge au-delà duquel les signaux d'un purl sont redemandés. */
export const SIGNALS_TTL = `interval '7 days'`
/** Composant à demander : date inconnue, ou signaux absents ou de plus de SIGNALS_TTL. */
/** 1.3.8 : composant dont la dernière version est cherchée (dépendance directe, ou SBOM qui ne les distingue pas). */
export const LATEST_CANDIDATE_SQL = `(c.direct IS TRUE OR NOT EXISTS (SELECT 1 FROM sbom_components d
                      WHERE d.scan_id = c.scan_id AND d.direct IS NOT NULL))`
/** 1.3.8 : dernière version absente ou de plus de SIGNALS_TTL. */
const LATEST_STALE_SQL = `NOT EXISTS (SELECT 1 FROM package_latest pl WHERE pl.purl = c.purl AND pl.checked_at > now() - ${SIGNALS_TTL})`
/** 1.3.8 : dernières versions cherchées au plus par lot (une requête de plus par paquet pour certains registres). */
export const MAX_LATEST = 500
/** Date ou signaux manquants (H5, W9) : seuls ces purl sont redemandés après une demande inachevée. */
const DATED_WANTED_SQL = `(c.published_at IS NULL OR NOT EXISTS (SELECT 1 FROM package_signals ps
                      WHERE ps.purl = c.purl AND ps.checked_at > now() - ${SIGNALS_TTL}))`
const WANTED_SQL = `(${DATED_WANTED_SQL} OR (${LATEST_CANDIDATE_SQL} AND ${LATEST_STALE_SQL}))`
/** Ordre d'un lot : dernières versions à chercher d'abord, puis dépendances directes. */
const WANT_LATEST_SQL = `(${LATEST_CANDIDATE_SQL} AND ${LATEST_STALE_SQL})`

/** Recopie les dates déjà connues ailleurs (même purl) ; renvoie le nombre de composants complétés. */
export async function fillKnownDates(db: Queryable, scanId: string): Promise<number> {
  const r = await db.query(
    `UPDATE sbom_components c SET published_at = o.published_at
       FROM (SELECT DISTINCT ON (k.purl) k.purl, k.published_at FROM sbom_components k
              WHERE k.published_at IS NOT NULL
                AND k.purl IN (SELECT x.purl FROM sbom_components x WHERE x.scan_id = $1 AND x.published_at IS NULL)) o
      WHERE c.scan_id = $1 AND c.published_at IS NULL AND c.purl = o.purl`, [scanId])
  return r.rowCount ?? 0
}

/**
 * 1.3.8 : paramètres d'une demande pour un lot : « latest » = nombre de purl en
 * tête du lot dont la dernière version est voulue (au plus MAX_LATEST).
 */
export function requestParams(purls: string[], wantLatest: Set<string>): { purls: string[], signals: true, latest?: number } {
  let n = 0
  while (n < purls.length && n < MAX_LATEST && wantLatest.has(purls[n]!)) n++
  return n ? { purls, signals: true, latest: n } : { purls, signals: true }
}

/** Découpe une liste de purl en lots de MAX_BATCH au plus et de taille bornée. */
export function batches(purls: string[]): string[][] {
  const out: string[][] = []
  let cur: string[] = []
  let size = 0
  for (const p of purls) {
    const len = Buffer.byteLength(p, 'utf8') + 3
    if (cur.length && (cur.length >= MAX_BATCH || size + len > MAX_BATCH_BYTES)) {
      out.push(cur)
      cur = []
      size = 0
    }
    cur.push(p)
    size += len
  }
  if (cur.length) out.push(cur)
  return out
}

/** Analyses récentes qui ont des composants datables sans date ni demande déjà faite. */
async function scansNeedingDates(db: Queryable, limit: number): Promise<string[]> {
  const r = await db.query<{ scan_id: string }>(
    `SELECT DISTINCT c.scan_id::text AS scan_id
       FROM sbom_components c JOIN scans s ON s.id = c.scan_id
      WHERE ${WANTED_SQL} AND ${DATED_SQL} AND s.queued_at > now() - ${RECENT}
        AND NOT EXISTS (SELECT 1 FROM helper_requests r
                         WHERE r.type = 'package-dates' AND r.params ->> 'scan_id' = c.scan_id::text)
      LIMIT $1`, [limit])
  return r.rows.map(x => x.scan_id)
}

/** Dépose les demandes d'une analyse ; renvoie le nombre de purl demandés. */
export async function requestScanDates(db: Queryable, requestsDir: string, scanId: string, now = new Date()): Promise<number> {
  await fillKnownDates(db, scanId)
  const r = await db.query<{ purl: string, latest: boolean }>(
    `SELECT c.purl, ${WANT_LATEST_SQL} AS latest FROM sbom_components c WHERE c.scan_id = $1 AND ${WANTED_SQL} AND ${DATED_SQL}
      ORDER BY ${WANT_LATEST_SQL} DESC, c.direct IS NOT TRUE, c.purl LIMIT 50000`,
    [scanId])
  // Au plus MAX_LATEST dernières versions par analyse (les candidats sont en tête).
  const want = new Set(r.rows.filter(x => x.latest).slice(0, MAX_LATEST).map(x => x.purl))
  const list = batches(r.rows.map(x => x.purl))
  for (const [i, purls] of list.entries()) {
    await submitRequest(db, requestsDir, 'package-dates', requestParams(purls, want), SYSTEM_REQUESTER, now, { scan_id: scanId, batch: i, batches: list.length })
  }
  if (!list.length) await recordDatesGap(db, scanId)
  return r.rows.length
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/

/** Date « AAAA-MM-JJTHH:MM:SSZ » qui existe (JavaScript accepte un 30 février, PostgreSQL non). */
export function realDate(d: string): boolean {
  const t = Date.parse(d)
  return DATE_RE.test(d) && Number.isFinite(t) && new Date(t).toISOString().slice(0, 19) === d.slice(0, 19)
}

/** Dates valides d'une sortie de demande (les autres valeurs sont ignorées). */
export function datesFromOutput(output: unknown): Map<string, string | null> {
  const out = new Map<string, string | null>()
  const dates = (output as { dates?: unknown } | null)?.dates
  if (!dates || typeof dates !== 'object' || Array.isArray(dates)) return out
  for (const [purl, d] of Object.entries(dates as Record<string, unknown>).slice(0, MAX_BATCH)) {
    if (!purl.startsWith('pkg:') || purl.length > 1024) continue
    if (d === null) out.set(purl, null)
    else if (typeof d === 'string' && realDate(d)) out.set(purl, d)
  }
  return out
}

/** W9 : signaux valides d'une sortie de demande (purl → signaux et dépôt) ; les signaux inconnus (null) sont ignorés. */
export function signalsFromOutput(output: unknown): Map<string, { signals: RegistrySignals, repo: string | null }> {
  const out = new Map<string, { signals: RegistrySignals, repo: string | null }>()
  const all = (output as { signals?: unknown } | null)?.signals
  if (!all || typeof all !== 'object' || Array.isArray(all)) return out
  for (const [purl, v] of Object.entries(all as Record<string, unknown>).slice(0, MAX_BATCH)) {
    if (!purl.startsWith('pkg:') || purl.length > 1024) continue
    const signals = cleanSignals(v)
    if (signals) out.set(purl, { signals, repo: cleanRepo((v as { repo?: unknown }).repo) })
  }
  return out
}

const LATEST_VERSION_RE = /^[A-Za-z0-9.+_~:!-]{1,128}$/

/**
 * 1.3.8 : dernières versions valides d'une sortie de demande (purl → version
 * et date, ou null si le registre n'a rien rendu).
 */
export function latestFromOutput(output: unknown): Map<string, { version: string, published: string | null } | null> {
  const out = new Map<string, { version: string, published: string | null } | null>()
  const all = (output as { latest?: unknown } | null)?.latest
  if (!all || typeof all !== 'object' || Array.isArray(all)) return out
  for (const [purl, v] of Object.entries(all as Record<string, unknown>).slice(0, MAX_BATCH)) {
    if (!purl.startsWith('pkg:') || purl.length > 1024) continue
    if (v === null) {
      out.set(purl, null)
      continue
    }
    const version = (v as { version?: unknown } | null)?.version
    const published = (v as { published?: unknown }).published
    if (typeof version !== 'string' || !LATEST_VERSION_RE.test(version)) continue
    out.set(purl, { version, published: typeof published === 'string' && realDate(published) ? published : null })
  }
  return out
}

/**
 * 1.3.8 : enregistre les dernières versions d'une demande. Une réponse vide
 * (null) n'est gardée que si la demande est allée au bout (keepUnknown) : sans
 * réseau, la dernière version connue reste.
 */
export async function storeLatest(db: Queryable, found: Map<string, { version: string, published: string | null } | null>, keepUnknown: boolean): Promise<number> {
  const rows = [...found].filter(e => e[1] !== null || keepUnknown)
  let n = 0
  if (rows.length) {
    const r = await db.query(
      `INSERT INTO package_latest (purl, latest_version, latest_at, checked_at)
         SELECT d.purl, d.v, d.at::timestamptz, now() FROM unnest($1::text[], $2::text[], $3::text[]) AS d(purl, v, at)
       ON CONFLICT (purl) DO UPDATE SET latest_version = EXCLUDED.latest_version, latest_at = EXCLUDED.latest_at,
                                        answered = true, checked_at = EXCLUDED.checked_at`,
      [rows.map(x => x[0]), rows.map(x => x[1]?.version ?? null), rows.map(x => x[1]?.published ?? null)])
    n += r.rowCount ?? 0
  }
  // Demande inachevée : les purl restés sans réponse ne sont redemandés qu'un jour plus tard
  // (sinon ils reviendraient en tête de chaque lot) ; une dernière version déjà connue est gardée.
  const unknown = keepUnknown ? [] : [...found].filter(e => e[1] === null).map(e => e[0])
  if (unknown.length) {
    const r = await db.query(
      `INSERT INTO package_latest (purl, latest_version, latest_at, answered, checked_at)
         SELECT d.purl, NULL, NULL, false, now() - ${SIGNALS_TTL} + interval '1 day' FROM unnest($1::text[]) AS d(purl)
       ON CONFLICT (purl) DO UPDATE SET checked_at = GREATEST(package_latest.checked_at, EXCLUDED.checked_at)`, [unknown])
    n += r.rowCount ?? 0
  }
  return n
}

/** W9 : enregistre les signaux d'une demande (purl par purl, remplacés en entier). */
export async function storeSignals(db: Queryable, found: Map<string, { signals: RegistrySignals, repo: string | null }>): Promise<number> {
  if (!found.size) return 0
  const rows = [...found]
  const r = await db.query(
    `INSERT INTO package_signals (purl, signals, repo, checked_at)
       SELECT d.purl, d.signals::jsonb, d.repo, now()
         FROM unnest($1::text[], $2::text[], $3::text[]) AS d(purl, signals, repo)
     ON CONFLICT (purl) DO UPDATE SET signals = EXCLUDED.signals, repo = EXCLUDED.repo, checked_at = EXCLUDED.checked_at`,
    [rows.map(x => x[0]), rows.map(x => JSON.stringify(x[1].signals)), rows.map(x => x[1].repo)])
  return r.rowCount ?? 0
}

/**
 * W9 : purl demandés pour lesquels le registre n'a rien rendu, alors que la
 * demande est allée au bout (ni hors ligne, ni inachevée) : une ligne sans
 * signaux évite de les redemander à chaque passe. Les derniers signaux connus
 * sont gardés (un paquet retiré du registre reste signalé).
 */
export async function storeUnanswered(db: Queryable, purls: string[]): Promise<number> {
  if (!purls.length) return 0
  const r = await db.query(
    `INSERT INTO package_signals (purl, signals, repo, checked_at)
       SELECT d.purl, NULL, NULL, now() FROM unnest($1::text[]) AS d(purl) WHERE d.purl ~ '^pkg:' AND length(d.purl) <= 1024
     ON CONFLICT (purl) DO UPDATE SET checked_at = EXCLUDED.checked_at`, [purls])
  return r.rowCount ?? 0
}

/** Couverture (G15) : composants datables restés sans date. */
export async function recordDatesGap(db: Queryable, scanId: string, offline = false): Promise<void> {
  const r = await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM sbom_components c WHERE c.scan_id = $1 AND c.published_at IS NULL AND ${DATED_SQL}`, [scanId])
  const n = r.rows[0]?.n ?? 0
  await db.query(
    `UPDATE scans SET coverage = jsonb_set(COALESCE(coverage, '{}'::jsonb), '{gaps}',
            COALESCE((SELECT jsonb_agg(g) FROM jsonb_array_elements(
                        CASE WHEN jsonb_typeof(coverage -> 'gaps') = 'array' THEN coverage -> 'gaps' ELSE '[]'::jsonb END) g
                       WHERE g ->> 'kind' IS DISTINCT FROM $2), '[]'::jsonb)
            || CASE WHEN $3::int > 0 THEN jsonb_build_array(jsonb_build_object('kind', $2::text, 'count', $3::int, 'offline', $4::boolean))
                    ELSE '[]'::jsonb END)
      WHERE id = $1`, [scanId, DATES_GAP_KIND, n, offline])
}

/** Nouvelles tentatives au plus pour les purl restés sans réponse (échéance, 429, 5xx). */
export const MAX_DATE_RETRIES = 2

interface DateRequest { id: string, scan_id: string | null, status: string, output: unknown, purls: unknown, attempt: unknown }

/** Applique une demande terminée (dates, signaux, couverture, nouvelle tentative). */
async function applyDateResult(db: Queryable, req: DateRequest, requestsDir?: string): Promise<void> {
  const dates = req.status === 'ok' ? datesFromOutput(req.output) : new Map<string, string | null>()
  const known = [...dates].filter((e): e is [string, string] => e[1] !== null)
  if (known.length) {
    // Toutes les analyses qui ont ce purl sans date en profitent.
    await db.query(
      `UPDATE sbom_components c SET published_at = d.published_at::timestamptz
         FROM unnest($1::text[], $2::text[]) AS d(purl, published_at)
        WHERE c.purl = d.purl AND c.published_at IS NULL`,
      [known.map(k => k[0]), known.map(k => k[1])])
  }
  const stats = (req.output as { stats?: { offline?: unknown, unfinished?: unknown, latest_unfinished?: unknown } } | null)?.stats
  const unfinished = typeof stats?.unfinished === 'number' ? stats.unfinished : 0
  if (req.status === 'ok') {
    const found = signalsFromOutput(req.output)
    await storeSignals(db, found)
    // Seuls les purl de la demande sont retenus, quoi que dise la sortie.
    const asked = new Set(Array.isArray(req.purls) ? req.purls.filter((p): p is string => typeof p === 'string') : [])
    const latest = new Map([...latestFromOutput(req.output)].filter(e => asked.has(e[0])))
    await storeLatest(db, latest, stats?.offline !== true && stats?.latest_unfinished === 0)
    if (unfinished === 0 && stats?.offline !== true && Array.isArray(req.purls)) {
      await storeUnanswered(db, req.purls.filter((p): p is string => typeof p === 'string' && !found.has(p)).slice(0, MAX_BATCH))
    }
  }
  await db.query(`UPDATE helper_requests SET params = params || '{"applied": true}'::jsonb WHERE id = $1`, [req.id])
  if (req.scan_id && /^[0-9a-f-]{36}$/.test(req.scan_id)) {
    await recordDatesGap(db, req.scan_id, stats?.offline === true)
    const attempt = typeof req.attempt === 'number' ? req.attempt : 0
    if (requestsDir && req.status === 'ok' && unfinished > 0 && stats?.offline !== true && attempt < MAX_DATE_RETRIES) {
      await retryUnanswered(db, requestsDir, req.scan_id, req.purls, attempt + 1)
    }
  }
}

/**
 * Applique les demandes terminées pas encore recopiées ; renvoie le nombre de
 * demandes traitées. Une demande qui échoue est marquée appliquée (avec
 * « apply_error ») pour ne pas bloquer les suivantes.
 */
export async function applyDateResults(db: Queryable, requestsDir?: string, log: (m: string) => void = console.warn): Promise<number> {
  const r = await db.query<DateRequest>(
    `SELECT id::text, params ->> 'scan_id' AS scan_id, status, output, params -> 'purls' AS purls, params -> 'attempt' AS attempt FROM helper_requests
      WHERE type = 'package-dates' AND status IN ('ok', 'error', 'rejected', 'lost') AND NOT (params ? 'applied')
      ORDER BY created_at LIMIT 20`)
  for (const req of r.rows) {
    try {
      await applyDateResult(db, req, requestsDir)
    }
    catch (err) {
      log(`[package-dates] ${req.id}: ${(err as Error).message}`)
      await db.query(`UPDATE helper_requests SET params = params || '{"applied": true, "apply_error": true}'::jsonb WHERE id = $1`, [req.id])
    }
  }
  return r.rows.length
}

/** W9 : intervalle minimal entre deux demandes de rafraîchissement des signaux. */
const REFRESH_EVERY = `interval '6 hours'`

/**
 * W9 : relit les signaux des derniers SBOM, même sans nouvelle analyse : les
 * purl sans ligne de moins de SIGNALS_TTL, dépendances directes d'abord, un
 * lot au plus, et aucune nouvelle demande tant que la précédente est ouverte
 * ou date de moins de 6 heures. Renvoie le nombre de purl demandés.
 */
export async function refreshStaleSignals(db: Queryable, requestsDir: string, now = new Date()): Promise<number> {
  const busy = await db.query(
    `SELECT 1 FROM helper_requests WHERE type = 'package-dates' AND params ? 'refresh'
        AND (NOT (params ? 'applied') OR created_at > $1::timestamptz - ${REFRESH_EVERY}) LIMIT 1`, [now])
  if (busy.rows.length) return 0
  const scans = (await latestSbomScans(db)).map(s => s.scan_id)
  if (!scans.length) return 0
  const r = await db.query<{ purl: string, latest: boolean }>(
    `SELECT c.purl, bool_or(${LATEST_CANDIDATE_SQL}) AS latest FROM sbom_components c
      WHERE c.scan_id = ANY ($1::uuid[]) AND ${DATED_SQL}
        AND (NOT EXISTS (SELECT 1 FROM package_signals ps WHERE ps.purl = c.purl AND ps.checked_at > $2::timestamptz - ${SIGNALS_TTL})
             OR (${LATEST_CANDIDATE_SQL}
                 AND NOT EXISTS (SELECT 1 FROM package_latest pl WHERE pl.purl = c.purl AND pl.checked_at > $2::timestamptz - ${SIGNALS_TTL})))
      GROUP BY c.purl ORDER BY bool_or(${LATEST_CANDIDATE_SQL}) DESC, bool_or(c.direct IS TRUE) DESC, c.purl LIMIT ${MAX_BATCH}`, [scans, now])
  const purls = batches(r.rows.map(x => x.purl))[0]
  if (!purls?.length) return 0
  const want = new Set(r.rows.filter(x => x.latest).map(x => x.purl))
  await submitRequest(db, requestsDir, 'package-dates', requestParams(purls, want), SYSTEM_REQUESTER, now, { refresh: true })
  return purls.length
}

/** Redépose une demande pour les purl de la demande précédente encore sans date. */
async function retryUnanswered(db: Queryable, requestsDir: string, scanId: string, purls: unknown, attempt: number): Promise<void> {
  if (!Array.isArray(purls)) return
  const left = await db.query<{ purl: string, latest: boolean }>(
    `SELECT c.purl, ${WANT_LATEST_SQL} AS latest FROM sbom_components c WHERE c.scan_id = $1 AND ${DATED_WANTED_SQL} AND c.purl = ANY ($2::text[])
      ORDER BY ${WANT_LATEST_SQL} DESC, c.direct IS NOT TRUE, c.purl`,
    [scanId, purls.filter((p): p is string => typeof p === 'string').slice(0, MAX_BATCH)])
  if (!left.rows.length) return
  const want = new Set(left.rows.filter(x => x.latest).map(x => x.purl))
  await submitRequest(db, requestsDir, 'package-dates', requestParams([...new Set(left.rows.map(x => x.purl))], want), SYSTEM_REQUESTER, new Date(), { scan_id: scanId, attempt })
}

/** W9 : la recherche des signaux à relire ne tourne qu'une fois toutes les 10 minutes. */
const REFRESH_CHECK_MS = 10 * 60_000
let lastRefresh = 0

/** Une passe (boucle d'ingestion de la console) ; ne lève jamais. */
export async function packageDatesTick(db: Queryable, requestsDir: string, log: (m: string) => void = console.warn): Promise<void> {
  try {
    await applyDateResults(db, requestsDir, log)
    for (const scanId of await scansNeedingDates(db, 3)) await requestScanDates(db, requestsDir, scanId)
    if (Date.now() - lastRefresh >= REFRESH_CHECK_MS) {
      lastRefresh = Date.now()
      await refreshStaleSignals(db, requestsDir)
    }
  }
  catch (err) {
    log(`[package-dates] ${(err as Error).message}`)
  }
}

/** Composants datables encore sans date et sans demande close pour cette analyse. */
async function datesPending(db: Queryable, scanId: string): Promise<boolean> {
  const r = await db.query<{ missing: boolean, open: boolean, asked: boolean }>(
    `SELECT EXISTS (SELECT 1 FROM sbom_components c WHERE c.scan_id = $1 AND ${WANTED_SQL} AND ${DATED_SQL}) AS missing,
            EXISTS (SELECT 1 FROM helper_requests r WHERE r.type = 'package-dates' AND r.params ->> 'scan_id' = $1::text
                     AND NOT (r.params ? 'applied')) AS open,
            EXISTS (SELECT 1 FROM helper_requests r WHERE r.type = 'package-dates' AND r.params ->> 'scan_id' = $1::text) AS asked`,
    [scanId])
  const row = r.rows[0]!
  return row.missing && (row.open || !row.asked)
}

/**
 * Avant le verdict d'une release : attend (au plus timeoutMs) que les dates
 * des composants soient connues ou que le helper ait répondu. Sans effet pour
 * les autres déclencheurs (la quarantaine y est seulement signalée).
 */
export async function awaitPackageDates(db: Pick<pg.Pool, 'query'>, scanId: string, opts: { timeoutMs?: number, pollMs?: number } = {}): Promise<boolean> {
  const t = await db.query<{ trigger: string }>('SELECT trigger FROM scans WHERE id = $1', [scanId])
  if (t.rows[0]?.trigger !== 'release') return true
  const end = Date.now() + (opts.timeoutMs ?? 90_000)
  for (;;) {
    if (!(await datesPending(db, scanId))) return true
    if (Date.now() >= end) return false
    await new Promise(resolve => setTimeout(resolve, opts.pollMs ?? 2000))
  }
}
