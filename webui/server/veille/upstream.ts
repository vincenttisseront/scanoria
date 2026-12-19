// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (docs/VEILLE.md, W10) : notes de version amont des dépendances
// directes. Les dépôts github.com viennent des registres (W9,
// package_signals.repo) pour les dépendances directes des derniers SBOM. La
// console dépose au plus une demande « upstream-releases » par heure (200
// dépôts au plus, chacun relu une fois par jour au plus) ; le helper lit le
// flux Atom public des releases. Au retour, une détection par mots-clés sans
// IA (shared/upstream.ts) garde les releases des 365 derniers jours qui
// parlent de sécurité ; elles sont affichées dans la page Veille, avec les
// projets qui utilisent une version publiée avant elles. Si le connecteur IA
// est actif, chaque nouvelle release détectée est proposée à la tâche
// upstream-release (texte public seulement, décision D6), marquée IA.
// Rien de tout cela n'entre dans le verdict.

import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { submitRequest } from '../utils/requests'
import { realDate, SYSTEM_REQUESTER } from '../sbom/dates'
import { latestSbomScans } from '../scans/recorrelate'
import { enqueueAiTask } from '../ai/enqueue'
import { detectSecurity, upstreamSubject, UPSTREAM_REPO_RE, UPSTREAM_TAG_RE } from '#shared/upstream'

export const UPSTREAM_BATCH = 200
export const UPSTREAM_WINDOW_DAYS = 365
/** Lecture IA précalculée : releases de moins de 90 jours, 20 par passe au plus. */
const AI_WINDOW_MS = 90 * 86_400_000
const MAX_AI_PER_PASS = 20
const RECHECK = `interval '1 day'`
const REQUEST_EVERY = `interval '1 hour'`
const HELPER_STATUS = ['ok', 'absent', 'invalid'] as const
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u0008\u000b-\u001f\u007f]/g

/** Dépôts amont des dépendances directes des derniers SBOM, jamais lus ou lus il y a plus d'un jour (les plus utilisés d'abord). */
export async function dueUpstreamRepos(db: Queryable, limit = UPSTREAM_BATCH): Promise<string[]> {
  const scanIds = (await latestSbomScans(db)).map(s => s.scan_id)
  if (!scanIds.length) return []
  const r = await db.query<{ repo: string }>(
    `SELECT ps.repo FROM sbom_components c JOIN package_signals ps ON ps.purl = c.purl
      WHERE c.scan_id = ANY ($1::uuid[]) AND c.direct IS TRUE AND ps.repo IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM upstream_repos u WHERE u.repo = ps.repo AND u.checked_at > now() - ${RECHECK})
      GROUP BY ps.repo ORDER BY count(DISTINCT c.project_id) DESC, ps.repo LIMIT $2`, [scanIds, limit])
  return r.rows.map(x => x.repo)
}

/** Dépose une demande si aucune n'est ouverte ni déposée depuis moins d'une heure ; renvoie le nombre de dépôts demandés. */
export async function requestUpstreamReleases(db: Queryable, requestsDir: string, now = new Date()): Promise<number> {
  const recent = await db.query(
    `SELECT 1 FROM helper_requests WHERE type = 'upstream-releases'
      AND (NOT (params ? 'applied') OR created_at > now() - ${REQUEST_EVERY}) LIMIT 1`)
  if (recent.rowCount) return 0
  const repos = await dueUpstreamRepos(db)
  if (!repos.length) return 0
  await submitRequest(db, requestsDir, 'upstream-releases', { repos: repos.map(r => r.slice('github.com/'.length)) }, SYSTEM_REQUESTER, now)
  return repos.length
}

interface Entry { tag: string, title: string, url: string, published_at: string, text: string }

const clean = (v: unknown, max: number) => (typeof v === 'string' ? v.replace(CONTROL_RE, '').slice(0, max) : '')

/** Releases bien formées d'un dépôt (la sortie du helper est revérifiée : lien de release du même dépôt, date, tag). */
export function entriesOf(repo: string, v: unknown): Entry[] {
  const list = (v as { entries?: unknown } | null)?.entries
  if (!Array.isArray(list)) return []
  const prefix = `https://${repo}/releases/tag/`
  const out: Entry[] = []
  for (const e of list.slice(0, 20)) {
    if (!e || typeof e !== 'object') continue
    const x = e as Record<string, unknown>
    const tag = typeof x.tag === 'string' ? x.tag : ''
    const url = typeof x.url === 'string' ? x.url : ''
    const at = typeof x.published_at === 'string' && realDate(x.published_at) ? x.published_at : null
    if (!UPSTREAM_TAG_RE.test(tag) || !at || url.length > 600 || !url.toLowerCase().startsWith(prefix) || /\s/.test(url)) continue
    out.push({ tag, title: clean(x.title, 300) || tag, url, published_at: at, text: clean(x.text, 4000) })
  }
  return out
}

/** Enregistre une demande terminée ; ajoute à fresh les sujets des releases nouvelles et récentes. */
async function applyUpstreamResult(db: Queryable, req: { id: string, status: string, output: unknown }, now: Date, fresh: string[]): Promise<void> {
  const since = now.getTime() - UPSTREAM_WINDOW_DAYS * 86_400_000
  const repos = req.status === 'ok' ? (req.output as { repos?: unknown } | null)?.repos : null
  if (!repos || typeof repos !== 'object' || Array.isArray(repos)) return
  for (const [short, v] of Object.entries(repos as Record<string, unknown>).slice(0, 300)) {
    const repo = `github.com/${short.toLowerCase()}`
    const status = (v as { status?: unknown } | null)?.status
    // « unfinished » (hors ligne, délai) : relu à la prochaine demande.
    if (!UPSTREAM_REPO_RE.test(repo) || !HELPER_STATUS.includes(status as never)) continue
    await db.query(
      `INSERT INTO upstream_repos (repo, status, checked_at) VALUES ($1, $2, $3)
       ON CONFLICT (repo) DO UPDATE SET status = EXCLUDED.status, checked_at = EXCLUDED.checked_at`, [repo, status, now])
    for (const e of entriesOf(repo, v)) {
      if (Date.parse(e.published_at) < since) continue
      const found = detectSecurity(e.title, e.text)
      if (!found.keywords.length) continue
      const ins = await db.query<{ inserted: boolean }>(
        `INSERT INTO upstream_releases (repo, tag, title, url, published_at, keywords, advisory_ids, excerpt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (repo, tag) DO UPDATE SET title = EXCLUDED.title, url = EXCLUDED.url, published_at = EXCLUDED.published_at,
           keywords = EXCLUDED.keywords, advisory_ids = EXCLUDED.advisory_ids, excerpt = EXCLUDED.excerpt
         RETURNING (xmax = 0) AS inserted`,
        [repo, e.tag, e.title, e.url, e.published_at, found.keywords, found.advisory_ids, e.text])
      const subject = upstreamSubject(repo, e.tag)
      if (ins.rows[0]?.inserted && subject && now.getTime() - Date.parse(e.published_at) < AI_WINDOW_MS) fresh.push(subject)
    }
  }
}

/**
 * Applique les demandes terminées ; renvoie les sujets des releases nouvelles
 * de moins de 90 jours (à lire par l'IA). Une demande qui échoue est marquée
 * appliquée (avec « apply_error ») pour ne pas bloquer les suivantes.
 */
export async function applyUpstreamResults(db: Queryable, now = new Date(), log: (m: string) => void = console.warn): Promise<string[]> {
  const r = await db.query<{ id: string, status: string, output: unknown }>(
    `SELECT id::text, status, output FROM helper_requests
      WHERE type = 'upstream-releases' AND status IN ('ok', 'error', 'rejected', 'lost') AND NOT (params ? 'applied')
      ORDER BY created_at LIMIT 5`)
  const fresh: string[] = []
  for (const req of r.rows) {
    let flag = '{"applied": true}'
    try {
      await applyUpstreamResult(db, req, now, fresh)
    }
    catch (err) {
      log(`[upstream] ${req.id}: ${(err as Error).message}`)
      flag = '{"applied": true, "apply_error": true}'
    }
    await db.query(`UPDATE helper_requests SET params = params || $2::jsonb WHERE id = $1`, [req.id, flag])
  }
  // Releases sorties de la fenêtre : oubliées.
  await db.query(`DELETE FROM upstream_releases WHERE published_at < $1`, [new Date(now.getTime() - UPSTREAM_WINDOW_DAYS * 86_400_000)])
  return fresh
}

/** Une passe (boucle d'ingestion de la console) ; ne lève jamais. */
export async function upstreamTick(db: Queryable, requestsDir: string, log: (m: string) => void = console.warn): Promise<void> {
  try {
    const fresh = await applyUpstreamResults(db, new Date(), log)
    // Sans connecteur, enqueueAiTask ne fait rien ; la tâche ne charge le texte que pour un projet qui accepte l'IA.
    for (const subjectId of fresh.slice(0, MAX_AI_PER_PASS)) {
      await enqueueAiTask(db, { kind: 'upstream-release', subjectType: 'upstream', subjectId, projectId: null })
    }
    await requestUpstreamReleases(db, requestsDir)
  }
  catch (err) {
    log(`[upstream] ${(err as Error).message}`)
  }
}

export interface UpstreamRelease {
  repo: string
  tag: string
  subject: string | null
  title: string
  url: string
  published_at: string
  keywords: string[]
  advisory_ids: string[]
  excerpt: string
  /** Projets qui ont ce dépôt en dépendance directe ; behind : version utilisée publiée avant la release (null : date inconnue). */
  projects: { id: string, slug: string, name: string, component: string, versions: string[], behind: boolean | null }[]
}

export const UpstreamQuery = z.strictObject({
  days: z.coerce.number().int().refine(d => [30, 90, 365].includes(d)).default(90),
  project_id: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(100),
})
export type UpstreamQuery = z.infer<typeof UpstreamQuery>

/** Releases amont détectées qui touchent les dépendances directes des derniers SBOM. */
export async function upstreamReleases(db: Queryable, q: UpstreamQuery): Promise<{ generated_at: string, days: number, truncated: boolean, items: UpstreamRelease[] }> {
  const scans = await latestSbomScans(db)
  const scanIds = scans.filter(s => !q.project_id || s.project_id === q.project_id.toLowerCase()).map(s => s.scan_id)
  const base = { generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), days: q.days }
  if (!scanIds.length) return { ...base, truncated: false, items: [] }
  const r = await db.query<Omit<UpstreamRelease, 'subject'> & { published_at: Date }>(
    `WITH used AS (
       SELECT ps.repo, c.project_id, min(c.name) AS component,
              (array_agg(DISTINCT c.version ORDER BY c.version) FILTER (WHERE c.version IS NOT NULL))[1:5] AS versions,
              min(c.published_at) AS oldest, bool_or(c.published_at IS NULL) AS unknown
         FROM sbom_components c JOIN package_signals ps ON ps.purl = c.purl
        WHERE c.scan_id = ANY ($1::uuid[]) AND c.direct IS TRUE AND ps.repo IS NOT NULL
        GROUP BY ps.repo, c.project_id)
     SELECT r.repo, r.tag, r.title, r.url, r.published_at, r.keywords, r.advisory_ids, left(r.excerpt, 600) AS excerpt,
            json_agg(json_build_object('id', p.id::text, 'slug', p.slug, 'name', p.name, 'component', u.component,
                     'versions', COALESCE(u.versions, '{}'),
                     'behind', CASE WHEN u.oldest IS NOT NULL AND u.oldest < r.published_at THEN true WHEN u.unknown THEN NULL ELSE false END)
                     ORDER BY p.name) AS projects
       FROM upstream_releases r JOIN used u ON u.repo = r.repo JOIN projects p ON p.id = u.project_id
      WHERE r.published_at >= now() - make_interval(days => $2)
      GROUP BY r.repo, r.tag ORDER BY r.published_at DESC, r.repo, r.tag LIMIT $3`, [scanIds, q.days, q.limit + 1])
  const items = r.rows.slice(0, q.limit).map(x => ({
    ...x,
    published_at: x.published_at.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    subject: upstreamSubject(x.repo, x.tag),
  }))
  return { ...base, truncated: r.rows.length > q.limit, items }
}
