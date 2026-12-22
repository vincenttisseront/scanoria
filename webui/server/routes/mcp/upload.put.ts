// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /mcp/upload (1.4.15) : envoi de l'archive du code local à analyser. Hors
// de /api : ni session, ni CSRF, et pas non plus le jeton MCP, pour qu'il n'ait
// jamais à passer par un shell. « Authorization: Upload scu_… » porte le ticket
// rendu par l'outil prepare_local_scan : usage unique, 15 minutes, un projet.
// Le droit d'envoyer est revérifié à l'envoi (jeton, compte, portée, projet).
// Corps : l'archive brute (zip, tar ou tar.gz), bornée ; rien n'est extrait ici.

import { defineEventHandler, getHeader, getRequestHost, setHeader, setResponseStatus, type H3Event } from 'h3'
import { getPool } from '../../utils/db'
import { writeAudit } from '../../utils/audit'
import { clientAddress } from '../../utils/http'
import { getMcpSettings } from '../../mcp/settings'
import { callerOfToken, mcpLabel } from '../../mcp/tokens'
import { assertVisible } from '../../mcp/access'
import { reserveScanSlot } from '../../mcp/quota'
import { ArchiveError, receiveArchive, removeUpload } from '../../projects/uploads'
import { LOCAL_MAX_BYTES, enqueueLocalScan, redeemTicket } from '../../scans/local'
import { badMcpTokenLimiter } from '../mcp.post'

function json(event: H3Event, status: number, body: unknown) {
  setResponseStatus(event, status)
  setHeader(event, 'content-type', 'application/json')
  return JSON.stringify(body)
}

export default defineEventHandler(async (event) => {
  setHeader(event, 'cache-control', 'no-store')
  setHeader(event, 'x-content-type-options', 'nosniff')
  const origin = getHeader(event, 'origin')
  // Envoi par un outil en ligne de commande : un navigateur (en-tête Origin) n'a rien à faire ici.
  if (origin && URL.parse(origin)?.host !== getRequestHost(event, { xForwardedHost: false })) return json(event, 403, { error: 'E_ORIGIN' })

  const db = getPool()
  if (!(await getMcpSettings(db)).enabled) return json(event, 403, { error: 'E_MCP_DISABLED' })

  // Taille annoncée refusée avant de consommer le ticket.
  const length = Number(getHeader(event, 'content-length') ?? 0)
  if (length > LOCAL_MAX_BYTES) return json(event, 413, { error: 'E_TOO_LARGE', max_bytes: LOCAL_MAX_BYTES })

  const ip = clientAddress(event) ?? 'unknown'
  const m = /^upload\s+(\S+)$/i.exec(getHeader(event, 'authorization') ?? '')
  const ticket = m ? await redeemTicket(db, m[1]!) : null
  const caller = ticket ? await callerOfToken(db, ticket.tokenId) : null
  if (!ticket || !caller || caller.role !== 'operator' || !caller.scopes.includes('scan')) {
    if (!badMcpTokenLimiter.hit(ip)) {
      setHeader(event, 'retry-after', badMcpTokenLimiter.retryAfterSeconds(ip))
      return json(event, 429, { error: 'E_RATE_LIMITED' })
    }
    return json(event, 401, { error: 'E_TICKET_INVALID', detail: 'unknown, used or expired upload ticket: ask for a new one with prepare_local_scan' })
  }
  // Projet toujours visible (archivé, « aucun envoi à l'IA » ou retiré du jeton depuis : refusé).
  const visible = await assertVisible(db, caller, ticket.projectId).then(() => true, () => false)
  if (!visible) return json(event, 404, { error: 'E_NOT_FOUND' })

  const slot = await reserveScanSlot(db, caller.tokenId)
  if (!slot) return json(event, 429, { error: 'E_QUOTA' })

  let uploadId: string | null = null
  // Une fois l'analyse en file, l'archive et la place du quota lui appartiennent.
  let queued = false
  try {
    const up = await receiveArchive(event.node.req, length, LOCAL_MAX_BYTES)
    uploadId = up.upload_id
    const scan = await enqueueLocalScan(db, { projectId: ticket.projectId, uploadId, requestedBy: caller.userId })
    queued = true
    await slot.use(scan.scanId)
    await writeAudit(db, {
      actor: { type: 'system', username: mcpLabel(caller) },
      action: 'scan.upload-local', outcome: 'success', targetType: 'scan', targetId: scan.scanId,
      details: { project_id: ticket.projectId, number: scan.number, format: up.format, size: up.size, via: 'mcp', user: caller.username, ip },
    })
    return json(event, 201, { scan_id: scan.scanId, number: scan.number, next: 'wait_for_verdict (no verdict for a local scan), then get_local_findings' })
  }
  catch (err) {
    if (!queued) {
      await removeUpload(uploadId)
      await slot.release()
    }
    if (err instanceof ArchiveError) return json(event, err.code === 'E_TOO_LARGE' ? 413 : 400, { error: err.code })
    if ((err as { code?: unknown }).code === 'E_SCAN_PROJECT_NOT_FOUND') return json(event, 404, { error: 'E_NOT_FOUND' })
    throw err
  }
})
