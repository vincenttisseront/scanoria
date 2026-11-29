// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (chantier C, F15, contrat 52) : catalogues privés vus par la console.
// - Un administrateur déclare la clé publique d'entreprise (Ed25519) après en
//   avoir confirmé l'empreinte SHA-256 ; seule la partie publique est gardée.
// - Chaque changement (ajout, URL, clé, activation, retrait) dépose une demande
//   set-private-catalog {catalog_id[, upload_id]} : le helper root relit la
//   ligne, vérifie l'index par la clé de ce catalogue seulement et publie.
// - Retirer ou désactiver un catalogue est refusé tant qu'un module installé en
//   vient (E_PRIVCAT_IN_USE), ici et à nouveau par le helper.
// - Index en erreur ou clé changée : alerte appliance.alert (contrat 43).

import { getPool, type Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { submitRequest, type Requester } from '../utils/requests'
import { readCatalogIndex, readModulesState } from '../utils/catalog'
import type { ConsoleConfig } from '../utils/config'
import type { ApiErrorCode } from '../utils/http'
import { notify } from '../notify'
import { isKeyProblem, officialFingerprint, parseEnterpriseKey, type KeyProblem } from './keys'
import { readPrivateView } from './view'

export const REFRESH_EVERY_MS = 24 * 3600 * 1000
export const MAX_CATALOGS = 20
const SYSTEM: Requester = { userId: 0, username: 'system' }

export class PrivateCatalogError extends Error {
  constructor(public status: number, public code: ApiErrorCode, public extra: Record<string, unknown> = {}) {
    super(code)
  }
}

export interface PrivateCatalogContext {
  cfg: ConsoleConfig
  actor: AuditActor
  requester: Requester
}

export interface PrivateCatalogRow {
  id: string
  name: string
  public_key: string
  fingerprint: string
  index_url: string | null
  enabled: boolean
  index_version: number | null
  last_refresh_at: string | null
  last_error: string | null
  added_by: string | null
  added_at: string
}

const ROW_COLUMNS = `c.id::text, c.name, c.public_key, c.fingerprint, c.index_url, c.enabled,
  c.index_version::int AS index_version, c.last_refresh_at, c.last_error, u.username AS added_by, c.added_at`

async function getRow(db: Queryable, id: string): Promise<PrivateCatalogRow | null> {
  const { rows } = await db.query<PrivateCatalogRow>(
    `SELECT ${ROW_COLUMNS} FROM private_catalogs c LEFT JOIN users u ON u.id = c.added_by WHERE c.id = $1`, [id])
  return rows[0] ?? null
}

async function requireRow(db: Queryable, id: string): Promise<PrivateCatalogRow> {
  const row = await getRow(db, id)
  if (!row) throw new PrivateCatalogError(404, 'E_NOT_FOUND')
  return row
}

/** Modules installés venus du catalogue privé « name ». */
export async function installedFrom(cfg: ConsoleConfig, name: string): Promise<string[]> {
  const state = await readModulesState(cfg.modulesStateFile)
  return state.modules.filter(m => m.origin === `private:${name}`).map(m => m.id).sort((a, b) => a.localeCompare(b))
}

async function ensureNotInUse(cfg: ConsoleConfig, name: string): Promise<void> {
  const used = await installedFrom(cfg, name)
  if (used.length) throw new PrivateCatalogError(409, 'E_PRIVCAT_IN_USE', { modules: used })
}

/** Clé collée → PEM et empreinte, confirmée par l'administrateur, jamais la clé officielle. */
async function checkKey(publicKey: string, confirmed: string): Promise<{ pem: string, fingerprint: string }> {
  const key = parseEnterpriseKey(publicKey)
  if (isKeyProblem(key)) throw new PrivateCatalogError(400, 'E_PRIVCAT_KEY', { reason: key.problem satisfies KeyProblem })
  if (key.fingerprint !== confirmed) throw new PrivateCatalogError(400, 'E_VALIDATION', { field: 'fingerprint' })
  if (key.fingerprint === await officialFingerprint()) throw new PrivateCatalogError(400, 'E_PRIVCAT_KEY', { reason: 'official' })
  return key
}

/** Aperçu sans effet : empreinte de la clé collée, à comparer par l'administrateur. */
export async function previewKey(publicKey: string): Promise<{ fingerprint: string }> {
  const key = parseEnterpriseKey(publicKey)
  if (isKeyProblem(key)) throw new PrivateCatalogError(400, 'E_PRIVCAT_KEY', { reason: key.problem satisfies KeyProblem })
  if (key.fingerprint === await officialFingerprint()) throw new PrivateCatalogError(400, 'E_PRIVCAT_KEY', { reason: 'official' })
  return { fingerprint: key.fingerprint }
}

async function submit(db: Queryable, ctx: Pick<PrivateCatalogContext, 'cfg' | 'requester'>, id: string, extra: { upload_id?: string, remove?: boolean, auto?: boolean } = {}) {
  const params: { catalog_id: string, upload_id?: string } = { catalog_id: id }
  if (extra.upload_id) params.upload_id = extra.upload_id
  const dbContext: Record<string, unknown> = {}
  if (extra.remove) dbContext.remove = true
  if (extra.auto) dbContext.auto = true
  return submitRequest(db, ctx.cfg.requestsDir, 'set-private-catalog', params, ctx.requester, new Date(), dbContext)
}

async function audit(db: Queryable, ctx: PrivateCatalogContext, action: string, id: string, details: Record<string, unknown>, outcome: 'success' | 'failure' = 'success') {
  await writeAudit(db, { actor: ctx.actor, action: `catalog.private.${action}`, outcome, targetType: 'private-catalog', targetId: id, details })
}

// --------------------------------------------------------------------------
// Lecture
// --------------------------------------------------------------------------

export async function listPrivateCatalogs(db: Queryable, cfg: ConsoleConfig) {
  const [{ rows }, view, state, index, official] = await Promise.all([
    db.query<PrivateCatalogRow>(`SELECT ${ROW_COLUMNS} FROM private_catalogs c LEFT JOIN users u ON u.id = c.added_by ORDER BY c.name`),
    readPrivateView(cfg.catalogIndexFile),
    readModulesState(cfg.modulesStateFile),
    readCatalogIndex(cfg.catalogIndexFile),
    officialFingerprint(),
  ])
  const pending = await db.query<{ catalog_id: string, id: string, status: string }>(
    `SELECT DISTINCT ON (params->>'catalog_id') params->>'catalog_id' AS catalog_id, id::text, status FROM helper_requests
      WHERE type = 'set-private-catalog' AND status IN ('pending', 'running') ORDER BY params->>'catalog_id', created_at DESC`)
  const pendingBy = new Map(pending.rows.map(p => [p.catalog_id, p]))
  const shadowed = new Set(index?.shadowed ?? [])
  return {
    official_fingerprint: official,
    max: MAX_CATALOGS,
    catalogs: rows.map((r) => {
      const published = view.catalogs.find(c => c.id === r.id) ?? null
      const modules = view.modules.filter(m => m.catalog_id === r.id).map(m => ({
        id: String(m.id),
        name: typeof m.name === 'string' ? m.name : String(m.id),
        version: typeof m.version === 'string' ? m.version : '',
        type: typeof m.type === 'string' ? m.type : '',
        shadowed: shadowed.has(String(m.id)),
      }))
      const origin = `private:${r.name}`
      return {
        id: r.id,
        name: r.name,
        origin,
        public_key: r.public_key,
        fingerprint: r.fingerprint,
        index_url: r.index_url,
        enabled: r.enabled,
        index_version: r.index_version,
        last_refresh_at: r.last_refresh_at,
        last_error: r.last_error,
        added_by: r.added_by,
        added_at: r.added_at,
        published: published ? { version: published.version, published_at: published.published_at, modules: published.modules } : null,
        modules,
        installed: state.modules.filter(m => m.origin === origin).map(m => m.id),
        pending: pendingBy.get(r.id) ? { request_id: pendingBy.get(r.id)!.id, status: pendingBy.get(r.id)!.status } : null,
      }
    }),
  }
}

// --------------------------------------------------------------------------
// Écritures
// --------------------------------------------------------------------------

export interface AddInput {
  name: string
  public_key: string
  fingerprint: string
  index_url?: string | null
}

export async function addPrivateCatalog(db: Queryable, input: AddInput, ctx: PrivateCatalogContext) {
  const key = await checkKey(input.public_key, input.fingerprint)
  const count = await db.query<{ n: number }>('SELECT count(*)::int AS n FROM private_catalogs')
  if ((count.rows[0]?.n ?? 0) >= MAX_CATALOGS) throw new PrivateCatalogError(409, 'E_PRECONDITION', { max: MAX_CATALOGS })
  let id: string
  try {
    const { rows } = await db.query<{ id: string }>(
      `INSERT INTO private_catalogs (name, public_key, fingerprint, index_url, added_by) VALUES ($1, $2, $3, $4, $5) RETURNING id::text`,
      [input.name, key.pem, key.fingerprint, input.index_url ?? null, ctx.actor.userId])
    id = rows[0]!.id
  }
  catch (err) {
    if ((err as { code?: string }).code === '23505') throw new PrivateCatalogError(409, 'E_EXISTS')
    throw err
  }
  await audit(db, ctx, 'add', id, { name: input.name, fingerprint: key.fingerprint, index_url: input.index_url ?? null })
  const req = input.index_url ? await submit(db, ctx, id) : null
  return { id, fingerprint: key.fingerprint, request_id: req?.id ?? null }
}

export interface UpdateInput {
  enabled?: boolean
  index_url?: string | null
  public_key?: string
  fingerprint?: string
}

export async function updatePrivateCatalog(db: Queryable, id: string, input: UpdateInput, ctx: PrivateCatalogContext) {
  const row = await requireRow(db, id)
  if (input.enabled === false && row.enabled) await ensureNotInUse(ctx.cfg, row.name)
  let key: { pem: string, fingerprint: string } | null = null
  if (input.public_key !== undefined) {
    if (!input.fingerprint) throw new PrivateCatalogError(400, 'E_VALIDATION', { field: 'fingerprint' })
    key = await checkKey(input.public_key, input.fingerprint)
    if (key.fingerprint === row.fingerprint) key = null
  }
  try {
    await db.query(
      `UPDATE private_catalogs SET enabled = COALESCE($2, enabled),
              index_url = CASE WHEN $3::boolean THEN $4 ELSE index_url END,
              public_key = COALESCE($5, public_key), fingerprint = COALESCE($6, fingerprint),
              last_error = CASE WHEN $6::text IS NOT NULL THEN NULL ELSE last_error END
        WHERE id = $1`,
      [id, input.enabled ?? null, input.index_url !== undefined, input.index_url ?? null, key?.pem ?? null, key?.fingerprint ?? null])
  }
  catch (err) {
    if ((err as { code?: string }).code === '23505') throw new PrivateCatalogError(409, 'E_EXISTS')
    throw err
  }
  await audit(db, ctx, 'update', id, {
    name: row.name,
    enabled: input.enabled ?? null,
    index_url: input.index_url === undefined ? undefined : input.index_url,
    ...(key ? { previous_fingerprint: row.fingerprint, fingerprint: key.fingerprint } : {}),
  })
  if (key) {
    // Clé changée : signalé aux administrateurs (un index signé par l'ancienne clé ne passe plus).
    await notify(db, {
      event: 'appliance.alert',
      dedupKey: `appliance.alert:private-catalog-key:${id}:${key.fingerprint}`.slice(0, 200),
      data: { title: `private catalog ${row.name}: key changed`, facts: { catalog: row.name, previous: row.fingerprint.slice(0, 16), fingerprint: key.fingerprint.slice(0, 16) }, link: '/catalog/private' },
    }).catch(() => 0)
  }
  const after = await requireRow(db, id)
  const req = (after.enabled && !after.index_url && input.enabled === undefined && !key) ? null : await submit(db, ctx, id)
  return { id, request_id: req?.id ?? null, key_changed: !!key }
}

export async function refreshPrivateCatalog(db: Queryable, id: string, ctx: PrivateCatalogContext, uploadId?: string) {
  const row = await requireRow(db, id)
  if (!row.enabled) throw new PrivateCatalogError(409, 'E_PRECONDITION', { reason: 'disabled' })
  if (!uploadId && !row.index_url) throw new PrivateCatalogError(409, 'E_PRECONDITION', { reason: 'no-source' })
  const req = await submit(db, ctx, id, { upload_id: uploadId })
  await audit(db, ctx, uploadId ? 'import' : 'refresh', id, { name: row.name, request_id: req.id })
  return { id, request_id: req.id }
}

export async function removePrivateCatalog(db: Queryable, id: string, ctx: PrivateCatalogContext) {
  const row = await requireRow(db, id)
  await ensureNotInUse(ctx.cfg, row.name)
  // Désactivé d'abord : le helper retire la publication, puis la ligne disparaît (résultat appliqué).
  await db.query('UPDATE private_catalogs SET enabled = false WHERE id = $1', [id])
  const req = await submit(db, ctx, id, { remove: true })
  await audit(db, ctx, 'remove', id, { name: row.name, fingerprint: row.fingerprint, request_id: req.id })
  return { id, request_id: req.id }
}

// --------------------------------------------------------------------------
// Résultats du helper et rafraîchissement quotidien
// --------------------------------------------------------------------------

interface ResultRow {
  id: string
  status: string
  code: string | null
  message: string | null
  output: Record<string, unknown> | null
  catalog_id: string
  remove: boolean
}

export async function applyPrivateCatalogResults(db: Queryable, now = new Date()): Promise<number> {
  const { rows } = await db.query<ResultRow>(
    `SELECT id::text, status, code, message, output, params->>'catalog_id' AS catalog_id, COALESCE((params->>'remove')::boolean, false) AS remove
       FROM helper_requests WHERE type = 'set-private-catalog' AND status IN ('ok', 'error', 'rejected', 'lost')
        AND NOT (params ? 'applied') ORDER BY created_at LIMIT 50`)
  for (const r of rows) {
    await applyOne(db, r, now)
    await db.query(`UPDATE helper_requests SET params = params || '{"applied": true}'::jsonb WHERE id = $1`, [r.id])
  }
  return rows.length
}

async function applyOne(db: Queryable, r: ResultRow, now: Date): Promise<void> {
  const row = await getRow(db, r.catalog_id)
  if (!row) return
  if (r.status === 'ok') {
    if (r.remove) {
      await db.query('DELETE FROM private_catalogs WHERE id = $1 AND enabled = false', [row.id])
      return
    }
    const version = typeof r.output?.version === 'number' ? r.output.version : null
    await db.query(
      `UPDATE private_catalogs SET last_refresh_at = $2, last_error = NULL,
              index_version = CASE WHEN $3::bigint IS NOT NULL THEN GREATEST(COALESCE(index_version, 0), $3::bigint) ELSE index_version END
        WHERE id = $1`, [row.id, now, version])
    return
  }
  const failure = `${r.code ?? 'E_INTERNAL'}${r.message ? `: ${r.message}` : ''}`.slice(0, 2000)
  await db.query('UPDATE private_catalogs SET last_error = $2, last_refresh_at = $3 WHERE id = $1', [row.id, failure, now])
  if (r.remove && r.code === 'E_PRIVCAT_IN_USE') await db.query('UPDATE private_catalogs SET enabled = true WHERE id = $1', [row.id])
  await notify(db, {
    event: 'appliance.alert',
    dedupKey: `appliance.alert:private-catalog:${row.id}:${r.code ?? 'E_INTERNAL'}:${now.toISOString().slice(0, 10)}`.slice(0, 200),
    data: { title: `private catalog ${row.name}: ${r.code ?? 'E_INTERNAL'}`, facts: { catalog: row.name, code: r.code ?? 'E_INTERNAL' }, link: '/catalog/private' },
  }).catch(() => 0)
}

/** Catalogues à URL déclarée, actifs, non vérifiés depuis REFRESH_EVERY_MS : rafraîchis d'office (principe 8). */
export async function scheduleRefreshes(db: Queryable, cfg: ConsoleConfig, now = new Date()): Promise<number> {
  const { rows } = await db.query<{ id: string }>(
    `SELECT c.id::text FROM private_catalogs c
      WHERE c.enabled AND c.index_url IS NOT NULL
        AND (c.last_refresh_at IS NULL OR c.last_refresh_at < $1)
        AND NOT EXISTS (SELECT 1 FROM helper_requests h WHERE h.type = 'set-private-catalog'
                         AND h.params->>'catalog_id' = c.id::text AND (h.status IN ('pending', 'running') OR h.created_at > $1))
      ORDER BY c.name LIMIT 5`, [new Date(now.getTime() - REFRESH_EVERY_MS)])
  for (const r of rows) await submit(db, { cfg, requester: SYSTEM }, r.id, { auto: true })
  return rows.length
}

export async function privateCatalogsPass(db: Queryable = getPool(), cfg: ConsoleConfig, now = new Date()): Promise<void> {
  await applyPrivateCatalogResults(db, now)
  await scheduleRefreshes(db, cfg, now)
}
