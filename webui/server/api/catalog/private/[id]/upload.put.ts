// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/catalog/private/:id/upload (admin) : appliance hors ligne. Reçoit
// l'index privé signé en archive tar à plat (scanoria-sdk sign --tar ; corps
// brut, en flux, 512 Mio au plus), le range dans <uploads>/<id>/catalog.tar,
// puis dépose set-private-catalog {catalog_id, upload_id} (202). Aucune
// vérification ici : le helper vérifie tout par la clé du catalogue, puis
// supprime le fichier.

import { randomUUID } from 'node:crypto'
import { createWriteStream } from 'node:fs'
import { mkdir, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { defineEventHandler, getHeader, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { apiError } from '../../../../utils/http'
import { refreshPrivateCatalog } from '../../../../catalog-private/service'
import { mapPrivateCatalogError, privateCatalogContext } from '../../../../catalog-private/http'
import { UUID_V4_RE } from '#shared/schemas'

const PRIVATE_UPLOAD_LIMIT = 512 * 1024 * 1024
const PRIVATE_UPLOAD_NAME = 'catalog.tar'

export default defineEventHandler(async (event) => {
  const ctx = privateCatalogContext(event)
  const id = getRouterParam(event, 'id') ?? ''
  if (!UUID_V4_RE.test(id)) throw apiError(404, 'E_NOT_FOUND')
  const refuse = (status: number, code: 'E_UPLOAD' | 'E_TOO_LARGE' | 'E_NOT_FOUND' | 'E_PRECONDITION') => {
    // Corps non lu : vidé pour répondre proprement au lieu de couper la connexion.
    event.node.req.resume()
    return apiError(status, code)
  }
  const row = await getPool().query<{ enabled: boolean }>('SELECT enabled FROM private_catalogs WHERE id = $1', [id])
  if (!row.rows[0]) throw refuse(404, 'E_NOT_FOUND')
  if (!row.rows[0].enabled) throw refuse(409, 'E_PRECONDITION')
  if (Number(getHeader(event, 'content-length') ?? '0') > PRIVATE_UPLOAD_LIMIT) throw refuse(413, 'E_TOO_LARGE')
  const uploadId = randomUUID()
  const dir = join(ctx.cfg.uploadsDir, uploadId)
  await mkdir(ctx.cfg.uploadsDir, { recursive: true, mode: 0o700 })
  await mkdir(dir, { mode: 0o700 })
  let received = 0
  const guard = new Transform({
    transform(chunk: Buffer, _enc, callback) {
      received += chunk.length
      if (received > PRIVATE_UPLOAD_LIMIT) callback(new Error('too large'))
      else callback(null, chunk)
    },
  })
  try {
    await pipeline(event.node.req, guard, createWriteStream(join(dir, PRIVATE_UPLOAD_NAME), { flags: 'wx', mode: 0o600 }))
  }
  catch {
    await rm(dir, { recursive: true, force: true }).catch(() => {})
    throw refuse(received > PRIVATE_UPLOAD_LIMIT ? 413 : 400, received > PRIVATE_UPLOAD_LIMIT ? 'E_TOO_LARGE' : 'E_UPLOAD')
  }
  if (received === 0) {
    await rm(dir, { recursive: true, force: true }).catch(() => {})
    throw apiError(400, 'E_UPLOAD')
  }
  try {
    const out = await refreshPrivateCatalog(getPool(), id, ctx, uploadId)
    setResponseStatus(event, 202)
    return { ...out, upload_id: uploadId, size: received }
  }
  catch (err) {
    await rm(dir, { recursive: true, force: true }).catch(() => {})
    mapPrivateCatalogError(err)
  }
})
