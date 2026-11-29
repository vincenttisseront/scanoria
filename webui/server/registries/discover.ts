// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H10 (0.10, chantier B) : découverte et analyse continue des images d'un
// registre interne, sans réglage (principe 8).
// - Découverte : dépôts et étiquettes (filtres include/exclude facultatifs),
//   chaque étiquette résolue en empreinte ; une ligne par (dépôt, empreinte).
//   Une étiquette déplacée donne une nouvelle empreinte, donc une nouvelle
//   analyse ; une image qui n'est plus vue reçoit gone_at.
// - Rattachement à un projet quand il est sans ambiguïté : étiquette OCI
//   org.opencontainers.image.source égale à l'adresse du dépôt d'un projet, ou
//   dernier segment du dépôt égal au nom court d'un projet. Sinon, l'image
//   reste dans le projet technique de son registre (source « image »).
// - Analyse PAR EMPREINTE avec le profil « conteneur », déclencheur « registry ».
//   Une image déjà analysée à cette empreinte n'est jamais relancée (V4) : une
//   base de vulnérabilités plus récente ne relance que la re-corrélation (F3).

import { trimEnd } from '../utils/text'
import type pg from 'pg'
import { createHash } from 'node:crypto'
import type { Queryable } from '../utils/db'
import { decryptSecret } from '../utils/secrets'
import { readAll } from '../deploy/registry'
import { globToRegExp, matchesFilters, registryClient, RegistryError, type RegistryClient, type RegistryKind } from './client'
import { selectManifest, stageImage, unstageImage } from './stage'

export const REGISTRY_TRIGGER = 'registry'
/** G17 : sous les analyses planifiées des dépôts. */
export const REGISTRY_PRIORITY = 15
/** Bornes d'un passage (principe 8 : aucune à régler). */
export const MAX_IMAGES = 5000
export const MAX_ENQUEUE_PER_PASS = 10
const RETRY_AFTER_MS = 24 * 3600_000
const SOURCE_LABEL = 'org.opencontainers.image.source'
const ACTIVE = ['queued', 'dispatched', 'running', 'ingesting']

export interface RegistryRow {
  id: string
  name: string
  kind: RegistryKind
  base_url: string
  credential_id: string | null
  include: string[]
  exclude: string[]
  enabled: boolean
}

export interface DiscoveryOutcome {
  repositories: number
  images: number
  added: number
  gone: number
  attached: number
  enqueued: number
  truncated: boolean
}

type Db = Pick<pg.Pool, 'connect' | 'query'>
export type ClientFactory = (row: RegistryRow, secret: { value: string, username: string | null } | null) => RegistryClient

const defaultFactory: ClientFactory = (row, secret) => registryClient({
  kind: row.kind, baseUrl: row.base_url, username: secret?.username ?? null, token: secret?.value ?? null,
})

export async function loadRegistry(db: Queryable, id: string): Promise<RegistryRow | null> {
  const r = await db.query<RegistryRow>(
    `SELECT id::text, name, kind, base_url, credential_id::text, include, exclude, enabled FROM registries WHERE id = $1`, [id])
  return r.rows[0] ?? null
}

export async function clientFor(db: Queryable, row: RegistryRow, factory: ClientFactory = defaultFactory): Promise<RegistryClient> {
  const secret = row.credential_id ? await decryptSecret(db, row.credential_id) : null
  return factory(row, secret ? { value: secret.value, username: secret.username } : null)
}

/** Adresse de dépôt comparable : schéma, hôte et chemin en minuscules, sans « .git » ni « / » final. */
export function normalizeSource(url: string): string | null {
  let u: URL
  try {
    u = new URL(url.trim())
  }
  catch {
    return null
  }
  if (u.protocol !== 'https:') return null
  const trimmed = trimEnd(u.pathname, '/')
  const path = (trimmed.endsWith('.git') ? trimmed.slice(0, -4) : trimmed).toLowerCase()
  return path ? `https://${u.host.toLowerCase()}${path}` : null
}

/** Étiquette OCI « source » de la configuration de l'image (null si absente ou illisible). */
export async function imageSource(client: RegistryClient, repo: string, digest: string): Promise<string | null> {
  try {
    const m = await selectManifest(client.oci, repo, digest)
    const cfg = (JSON.parse(m.body.toString('utf8')) as { config?: { digest?: unknown, size?: unknown } }).config
    if (typeof cfg?.digest !== 'string' || Number(cfg.size) > 1024 * 1024) return null
    const { body } = await client.oci.blobStream(repo, cfg.digest)
    const raw = await readAll(body, 1024 * 1024)
    if (`sha256:${createHash('sha256').update(raw).digest('hex')}` !== cfg.digest) return null
    const parsed = JSON.parse(raw.toString('utf8')) as { config?: { Labels?: Record<string, unknown> } }
    const v = parsed.config?.Labels?.[SOURCE_LABEL]
    return typeof v === 'string' && v.length <= 512 ? v : null
  }
  catch {
    return null
  }
}

/** Projet d'une image : source OCI, sinon nom court ; null si ambigu ou inconnu. */
export async function matchProject(db: Queryable, repository: string, source: string | null): Promise<string | null> {
  const norm = source ? normalizeSource(source) : null
  if (norm) {
    const r = await db.query<{ id: string }>(
      `SELECT id::text FROM projects
        WHERE archived_at IS NULL AND source_kind = 'git' AND repo_url IS NOT NULL
          AND lower(regexp_replace(regexp_replace(repo_url, '/+$', ''), '\\.git$', '')) = $1
        LIMIT 2`, [norm])
    if (r.rowCount === 1) return r.rows[0]!.id
  }
  const last = repository.split('/').pop()!
  const r = await db.query<{ id: string }>(
    `SELECT id::text FROM projects WHERE archived_at IS NULL AND source_kind = 'git' AND slug = $1 LIMIT 2`, [last])
  return r.rowCount === 1 ? r.rows[0]!.id : null
}

/** Projet technique d'un registre (source « image »), créé au besoin. */
export async function ensureRegistryProject(db: Queryable, row: Pick<RegistryRow, 'id' | 'name'>): Promise<string> {
  const found = await db.query<{ id: string }>('SELECT id::text FROM projects WHERE registry_id = $1', [row.id])
  if (found.rows[0]) return found.rows[0].id
  const ins = await db.query<{ id: string }>(
    `INSERT INTO projects (slug, name, source_kind, registry_id, schedule, profile_id, gate_id)
     SELECT $2, $3, 'image', $1, 'none',
            (SELECT id FROM profiles WHERE slug = 'conteneur' AND builtin),
            (SELECT id FROM gates WHERE slug = 'defaut' AND builtin)
     ON CONFLICT (registry_id) DO NOTHING
     RETURNING id::text`,
    [row.id, `registre-${row.name}`.slice(0, 63), `Registre ${row.name}`])
  if (ins.rows[0]) return ins.rows[0].id
  return (await db.query<{ id: string }>('SELECT id::text FROM projects WHERE registry_id = $1', [row.id])).rows[0]!.id
}

interface Seen { repository: string, tag: string, digest: string }

/** Inventaire du registre : (dépôt, étiquette, empreinte), filtres appliqués, borné. */
export async function inventory(client: RegistryClient, row: Pick<RegistryRow, 'include' | 'exclude'>): Promise<{ repositories: number, images: Seen[], truncated: boolean }> {
  // Un dépôt exclu en entier n'est même pas listé ; les autres filtres portent aussi sur « dépôt:étiquette ».
  const repos = (await client.listRepositories()).filter(r => !row.exclude.some(p => globToRegExp(p).test(r)))
  const images: Seen[] = []
  let truncated = false
  let count = 0
  for (const repository of repos) {
    const tags = await client.listTags(repository)
    const kept = tags.filter(t => matchesFilters(repository, t, row.include, row.exclude))
    if (kept.length) count++
    for (const tag of kept) {
      if (images.length >= MAX_IMAGES) {
        truncated = true
        break
      }
      try {
        images.push({ repository, tag, digest: await client.resolveDigest(repository, tag) })
      }
      catch (e) {
        // Étiquette supprimée entre la liste et la résolution : ignorée à ce passage.
        if (!(e instanceof RegistryError && e.code === 'E_REGISTRY_NOT_FOUND')) throw e
      }
    }
    if (truncated) break
  }
  return { repositories: count, images, truncated }
}

/** Un passage de découverte d'un registre ; met à jour les lignes et met en file les analyses. */
export async function discoverRegistry(db: Db, id: string, opts: { imagesDir: string, factory?: ClientFactory, stage?: typeof stageImage }): Promise<DiscoveryOutcome> {
  const row = await loadRegistry(db, id)
  if (!row) throw new RegistryError('E_REGISTRY_NOT_FOUND')
  const out: DiscoveryOutcome = { repositories: 0, images: 0, added: 0, gone: 0, attached: 0, enqueued: 0, truncated: false }
  let client: RegistryClient
  try {
    client = await clientFor(db, row, opts.factory)
    const inv = await inventory(client, row)
    out.repositories = inv.repositories
    out.truncated = inv.truncated
    const started = (await db.query<{ now: Date }>('SELECT now()')).rows[0]!.now
    // Une ligne par (dépôt, empreinte) ; l'étiquette retenue est la première par ordre.
    const byKey = new Map<string, Seen>()
    for (const img of inv.images) {
      const k = `${img.repository}@${img.digest}`
      const cur = byKey.get(k)
      if (!cur || img.tag.localeCompare(cur.tag) < 0) byKey.set(k, img)
    }
    out.images = byKey.size
    for (const img of byKey.values()) {
      const r = await db.query<{ inserted: boolean }>(
        `INSERT INTO registry_images (registry_id, repository, tag, digest, last_seen_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (registry_id, repository, digest)
         DO UPDATE SET tag = EXCLUDED.tag, last_seen_at = now(), gone_at = NULL
         RETURNING (xmax = 0) AS inserted`, [row.id, img.repository, img.tag, img.digest])
      if (r.rows[0]?.inserted) out.added++
    }
    // Image plus vue (étiquette retirée ou déplacée) : gone_at, dépôt retiré. Jamais sur un inventaire tronqué.
    if (!inv.truncated) {
      const gone = await db.query<{ id: string }>(
        `UPDATE registry_images SET gone_at = now()
          WHERE registry_id = $1 AND gone_at IS NULL AND last_seen_at < $2 RETURNING id::text`, [row.id, started])
      out.gone = gone.rowCount ?? 0
      for (const g of gone.rows) await unstageImage(opts.imagesDir, g.id).catch(() => {})
    }
    out.attached = await attachProjects(db, row, client)
    await refreshScanned(db, row.id, opts.imagesDir)
    out.enqueued = await enqueueImages(db, row, client, opts)
    await db.query('UPDATE registries SET last_discovery_at = now(), last_error = NULL WHERE id = $1', [row.id])
    return out
  }
  catch (e) {
    const code = e instanceof RegistryError ? e.message : 'E_REGISTRY_UNREACHABLE'
    await db.query('UPDATE registries SET last_discovery_at = now(), last_error = $2 WHERE id = $1', [row.id, code.slice(0, 200)])
    throw e instanceof RegistryError ? e : new RegistryError('E_REGISTRY_UNREACHABLE')
  }
}

async function attachProjects(db: Queryable, row: RegistryRow, client: RegistryClient): Promise<number> {
  const r = await db.query<{ id: string, repository: string, digest: string }>(
    `SELECT id::text, repository, digest FROM registry_images
      WHERE registry_id = $1 AND gone_at IS NULL AND project_id IS NULL AND scanned_digest IS NULL
      ORDER BY first_seen_at LIMIT 50`, [row.id])
  let n = 0
  for (const img of r.rows) {
    const project = await matchProject(db, img.repository, await imageSource(client, img.repository, img.digest))
    if (project) {
      await db.query('UPDATE registry_images SET project_id = $2 WHERE id = $1 AND project_id IS NULL', [img.id, project])
      n++
    }
  }
  return n
}

/** Analyse terminée : empreinte notée (V4), dépôt retiré. */
async function refreshScanned(db: Queryable, registryId: string, imagesDir: string): Promise<void> {
  const done = await db.query<{ id: string }>(
    `UPDATE registry_images ri SET scanned_digest = ri.digest
       FROM scans s
      WHERE ri.registry_id = $1 AND s.id = ri.last_scan_id AND s.status = 'done'
        AND ri.scanned_digest IS DISTINCT FROM ri.digest
      RETURNING ri.id::text`, [registryId])
  const failed = await db.query<{ id: string }>(
    `SELECT ri.id::text FROM registry_images ri JOIN scans s ON s.id = ri.last_scan_id
      WHERE ri.registry_id = $1 AND s.status IN ('error', 'cancelled')`, [registryId])
  for (const r of [...done.rows, ...failed.rows]) await unstageImage(imagesDir, r.id).catch(() => {})
}

async function enqueueImages(db: Db, row: RegistryRow, client: RegistryClient, opts: { imagesDir: string, stage?: typeof stageImage }): Promise<number> {
  const due = await db.query<{ id: string, repository: string, digest: string, project_id: string | null }>(
    `SELECT ri.id::text, ri.repository, ri.digest, ri.project_id::text
       FROM registry_images ri LEFT JOIN scans s ON s.id = ri.last_scan_id
      WHERE ri.registry_id = $1 AND ri.gone_at IS NULL
        AND ri.scanned_digest IS DISTINCT FROM ri.digest
        AND (ri.project_id IS NULL OR EXISTS (SELECT 1 FROM projects p WHERE p.id = ri.project_id AND p.archived_at IS NULL))
        AND (s.id IS NULL OR (s.status NOT IN (${ACTIVE.map(a => `'${a}'`).join(', ')})
             AND (s.status = 'done' OR s.finished_at IS NULL OR s.finished_at < now() - $2::interval)))
      ORDER BY ri.first_seen_at LIMIT $3`,
    [row.id, `${RETRY_AFTER_MS / 1000} seconds`, MAX_ENQUEUE_PER_PASS])
  const stage = opts.stage ?? stageImage
  let n = 0
  for (const img of due.rows) {
    // Projet archivé : rien n'est téléchargé (l'analyse serait refusée).
    const projectId = img.project_id ?? await ensureRegistryProject(db, row)
    if (!(await db.query('SELECT 1 FROM projects WHERE id = $1 AND archived_at IS NULL', [projectId])).rowCount) continue
    try {
      await stage(client.oci, img.repository, img.digest, opts.imagesDir, img.id)
    }
    catch (e) {
      // Image trop grosse ou illisible : notée sur le registre, jamais analysée à moitié.
      await db.query('UPDATE registries SET last_error = $2 WHERE id = $1', [row.id, (e instanceof RegistryError ? e.message : 'E_REGISTRY_UNREACHABLE').slice(0, 200)])
      continue
    }
    if (await enqueueImageScan(db, { projectId, imageId: img.id, ref: `image:${row.name}/${img.repository}` })) n++
  }
  return n
}

/** Met en file l'analyse d'une image (profil « conteneur ») ; null si une est déjà active. */
export async function enqueueImageScan(db: Pick<pg.Pool, 'connect'>, input: { projectId: string, imageId: string, ref: string }): Promise<string | null> {
  const client = await db.connect()
  try {
    await client.query('BEGIN')
    const p = await client.query<{ gate_id: string }>(
      'SELECT gate_id FROM projects WHERE id = $1 AND archived_at IS NULL FOR UPDATE', [input.projectId])
    const dup = await client.query(
      `SELECT 1 FROM scans WHERE registry_image_id = $1 AND trigger = $2 AND status IN (${ACTIVE.map(a => `'${a}'`).join(', ')}) LIMIT 1`,
      [input.imageId, REGISTRY_TRIGGER])
    if (!p.rows[0] || dup.rowCount) {
      await client.query('COMMIT')
      return null
    }
    const ins = await client.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, registry_image_id)
       VALUES ($1, (SELECT COALESCE(max(number), 0) + 1 FROM scans WHERE project_id = $1), $2, $3, $4,
               (SELECT id FROM profiles WHERE slug = 'conteneur' AND builtin), $5, $6)
       RETURNING id::text`,
      [input.projectId, REGISTRY_TRIGGER, REGISTRY_PRIORITY, input.ref.slice(0, 255), p.rows[0].gate_id, input.imageId])
    await client.query('UPDATE registry_images SET last_scan_id = $2 WHERE id = $1', [input.imageId, ins.rows[0]!.id])
    await client.query('COMMIT')
    return ins.rows[0]!.id
  }
  catch (err) {
    await client.query('ROLLBACK').catch(() => {})
    throw err
  }
  finally {
    client.release()
  }
}

/**
 * Entre deux découvertes : empreintes analysées notées et analyses suivantes
 * mises en file (au plus MAX_ENQUEUE_PER_PASS à la fois, G17).
 */
export async function progressRegistry(db: Db, id: string, opts: { imagesDir: string, factory?: ClientFactory }): Promise<number> {
  const row = await loadRegistry(db, id)
  if (!row || !row.enabled) return 0
  await refreshScanned(db, row.id, opts.imagesDir)
  const pending = await db.query(
    `SELECT 1 FROM registry_images WHERE registry_id = $1 AND gone_at IS NULL AND scanned_digest IS DISTINCT FROM digest LIMIT 1`, [row.id])
  if (!pending.rowCount) return 0
  return enqueueImages(db, row, await clientFor(db, row, opts.factory), opts)
}

/**
 * Passage planifié : découverte des registres dus (tous les `everyMs`), puis
 * avancement des autres ; une erreur n'arrête pas les autres registres.
 */
export async function discoveryPass(db: Db, opts: { imagesDir: string, everyMs: number, log?: (m: string) => void, factory?: ClientFactory }): Promise<number> {
  const r = await db.query<{ id: string, name: string, due: boolean }>(
    `SELECT id::text, name, (last_discovery_at IS NULL OR last_discovery_at < now() - $1::interval) AS due
       FROM registries WHERE enabled ORDER BY last_discovery_at NULLS FIRST LIMIT 50`, [`${Math.round(opts.everyMs / 1000)} seconds`])
  let n = 0
  for (const reg of r.rows) {
    try {
      if (reg.due) {
        await discoverRegistry(db, reg.id, { imagesDir: opts.imagesDir, factory: opts.factory })
        n++
      }
      else {
        await progressRegistry(db, reg.id, opts)
      }
    }
    catch (e) {
      opts.log?.(`registries: pass on ${reg.name} failed (${e instanceof RegistryError ? e.code : 'error'})`)
    }
  }
  return n
}
