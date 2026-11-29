// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H10 (0.10, chantier B) : registres surveillés, déclarés par un administrateur
// (adresse HTTPS, jeton « registry-token » chiffré, filtres facultatifs).
// Le jeton n'est jamais renvoyé ni journalisé ; l'audit ne garde que le nom,
// le type, l'adresse et les filtres.

import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { deleteSecret, encryptSecret, rotateSecret } from '../utils/secrets'
import { REGISTRY_KINDS, registryHost, RegistryError } from './client'
import { unstageImage } from './stage'

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,39}$/
const PATTERN_RE = /^[A-Za-z0-9._/:*?-]{1,200}$/

const baseUrl = z.string().max(512).refine((u) => {
  try {
    registryHost(u)
    return true
  }
  catch {
    return false
  }
}, { message: 'https URL without path' })
const patterns = z.array(z.string().regex(PATTERN_RE)).max(32).refine(l => new Set(l).size === l.length)
const token = z.string().min(1).max(4096).regex(/^[\x21-\x7e]+$/)
const username = z.string().min(1).max(255).regex(/^[^:\s]+$/)

export const registryCreateSchema = z.strictObject({
  name: z.string().regex(NAME_RE),
  kind: z.enum(REGISTRY_KINDS),
  base_url: baseUrl,
  username: username.optional(),
  token: token.optional(),
  include: patterns.optional(),
  exclude: patterns.optional(),
})
export type RegistryCreate = z.infer<typeof registryCreateSchema>

export const registryUpdateSchema = z.strictObject({
  base_url: baseUrl.optional(),
  username: username.nullable().optional(),
  token: token.nullable().optional(),
  include: patterns.optional(),
  exclude: patterns.optional(),
  enabled: z.boolean().optional(),
})
export type RegistryUpdate = z.infer<typeof registryUpdateSchema>

export class RegistryServiceError extends Error {
  constructor(readonly code: 'E_EXISTS' | 'E_NOT_FOUND' | 'E_VALIDATION') {
    super(code)
    this.name = 'RegistryServiceError'
  }
}

export interface PublicRegistry {
  id: string
  name: string
  kind: string
  base_url: string
  include: string[]
  exclude: string[]
  enabled: boolean
  has_token: boolean
  last_discovery_at: string | null
  last_error: string | null
  created_at: string
  images: number
  scanned: number
  gone: number
  project_id: string | null
}

const SELECT = `
  SELECT r.id::text, r.name, r.kind, r.base_url, r.include, r.exclude, r.enabled,
         r.credential_id IS NOT NULL AS has_token, r.last_discovery_at, r.last_error, r.created_at,
         (SELECT count(*)::int FROM registry_images i WHERE i.registry_id = r.id AND i.gone_at IS NULL) AS images,
         (SELECT count(*)::int FROM registry_images i WHERE i.registry_id = r.id AND i.gone_at IS NULL AND i.scanned_digest = i.digest) AS scanned,
         (SELECT count(*)::int FROM registry_images i WHERE i.registry_id = r.id AND i.gone_at IS NOT NULL) AS gone,
         (SELECT p.id::text FROM projects p WHERE p.registry_id = r.id) AS project_id
    FROM registries r`

export async function listRegistries(db: Queryable): Promise<PublicRegistry[]> {
  return (await db.query<PublicRegistry>(`${SELECT} ORDER BY r.name`)).rows
}

export async function getRegistry(db: Queryable, id: string): Promise<PublicRegistry | null> {
  return (await db.query<PublicRegistry>(`${SELECT} WHERE r.id = $1`, [id])).rows[0] ?? null
}

function auditDetails(r: { name: string, kind: string, base_url: string, include?: string[], exclude?: string[] }) {
  return { name: r.name, kind: r.kind, base_url: r.base_url, include: r.include ?? [], exclude: r.exclude ?? [] }
}

export async function createRegistry(db: Queryable, input: RegistryCreate, actor: AuditActor & { userId: number }): Promise<PublicRegistry> {
  const exists = await db.query('SELECT 1 FROM registries WHERE name = $1', [input.name])
  if (exists.rowCount) throw new RegistryServiceError('E_EXISTS')
  const credentialId = input.token
    ? await encryptSecret(db, { kind: 'registry-token', value: input.token, username: input.username, createdBy: actor.userId })
    : null
  const r = await db.query<{ id: string }>(
    `INSERT INTO registries (name, kind, base_url, credential_id, include, exclude, created_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`,
    [input.name, input.kind, input.base_url, credentialId, input.include ?? [], input.exclude ?? [], actor.userId])
  const id = r.rows[0]!.id
  await writeAudit(db, { actor, action: 'registries.create', outcome: 'success', targetType: 'registry', targetId: id, details: auditDetails(input) })
  return (await getRegistry(db, id))!
}

export async function updateRegistry(db: Queryable, id: string, input: RegistryUpdate, actor: AuditActor & { userId: number }): Promise<PublicRegistry> {
  const cur = await db.query<{ name: string, kind: string, base_url: string, credential_id: string | null }>(
    'SELECT name, kind, base_url, credential_id::text FROM registries WHERE id = $1', [id])
  const row = cur.rows[0]
  if (!row) throw new RegistryServiceError('E_NOT_FOUND')
  let credentialId = row.credential_id
  if (input.token === null) {
    if (credentialId) await db.query('UPDATE registries SET credential_id = NULL WHERE id = $1', [id])
    if (credentialId) await deleteSecret(db, credentialId)
    credentialId = null
  }
  else if (input.token !== undefined) {
    if (credentialId) await rotateSecret(db, credentialId, input.token, input.username ?? undefined)
    else credentialId = await encryptSecret(db, { kind: 'registry-token', value: input.token, username: input.username ?? undefined, createdBy: actor.userId })
  }
  await db.query(
    `UPDATE registries SET base_url = COALESCE($2, base_url), include = COALESCE($3, include), exclude = COALESCE($4, exclude),
            enabled = COALESCE($5, enabled), credential_id = $6,
            last_error = CASE WHEN $2::text IS NOT NULL OR $7 THEN NULL ELSE last_error END
      WHERE id = $1`,
    [id, input.base_url ?? null, input.include ?? null, input.exclude ?? null, input.enabled ?? null, credentialId, input.token !== undefined])
  const changed = Object.keys(input).filter(k => k !== 'token' && k !== 'username')
  await writeAudit(db, {
    actor, action: 'registries.update', outcome: 'success', targetType: 'registry', targetId: id,
    details: { name: row.name, changed, token_changed: input.token !== undefined, ...(input.base_url ? { base_url: input.base_url } : {}) },
  })
  return (await getRegistry(db, id))!
}

/** Supprime le registre, ses images découvertes (ON DELETE CASCADE), son projet technique et son jeton. */
export async function deleteRegistry(db: Queryable, id: string, actor: AuditActor, imagesDir: string): Promise<void> {
  const cur = await db.query<{ name: string, kind: string, base_url: string, credential_id: string | null }>(
    'SELECT name, kind, base_url, credential_id::text FROM registries WHERE id = $1', [id])
  const row = cur.rows[0]
  if (!row) throw new RegistryServiceError('E_NOT_FOUND')
  const images = await db.query<{ id: string }>('SELECT id::text FROM registry_images WHERE registry_id = $1', [id])
  await db.query('DELETE FROM registries WHERE id = $1', [id])
  if (row.credential_id) await deleteSecret(db, row.credential_id)
  for (const i of images.rows) await unstageImage(imagesDir, i.id).catch(() => {})
  await writeAudit(db, { actor, action: 'registries.delete', outcome: 'success', targetType: 'registry', targetId: id, details: auditDetails(row) })
}

export interface PublicImage {
  id: string
  repository: string
  tag: string | null
  digest: string
  project_id: string | null
  project_slug: string | null
  project_name: string | null
  scanned: boolean
  last_scan_id: string | null
  last_scan_number: number | null
  last_scan_status: string | null
  verdict: string | null
  first_seen_at: string
  last_seen_at: string
  gone_at: string | null
}

export async function listImages(db: Queryable, registryId: string, opts: { includeGone?: boolean, limit?: number } = {}): Promise<PublicImage[]> {
  const r = await db.query<PublicImage>(
    `SELECT i.id::text, i.repository, i.tag, i.digest, i.project_id::text, p.slug AS project_slug, p.name AS project_name,
            i.scanned_digest = i.digest AS scanned, i.last_scan_id::text, s.number AS last_scan_number,
            s.status AS last_scan_status, s.verdict, i.first_seen_at, i.last_seen_at, i.gone_at
       FROM registry_images i
       LEFT JOIN projects p ON p.id = i.project_id
       LEFT JOIN scans s ON s.id = i.last_scan_id
      WHERE i.registry_id = $1 AND ($2 OR i.gone_at IS NULL)
      ORDER BY i.repository, i.last_seen_at DESC
      LIMIT $3`, [registryId, opts.includeGone === true, Math.min(Math.max(opts.limit ?? 500, 1), 2000)])
  return r.rows.map(i => ({ ...i, scanned: i.scanned === true }))
}

/** Code public d'une erreur de registre (jamais de texte venu du registre). */
export function registryReason(e: unknown): string {
  return e instanceof RegistryError ? e.code : 'E_REGISTRY_UNREACHABLE'
}
