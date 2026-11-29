// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/assistant/conversations/:id/stream?message=<id> (viewer, auteur
// seulement) : réponse au fil de l'eau, en événements serveur (SSE) :
// « state » (en file), « partial » (texte visible cumulé, échappé), puis
// « done » (message enregistré, citations revérifiées) ou « failed » (cause).
// Une réponse interrompue n'est jamais présentée comme finale. Le flux suit
// l'état de la tâche en base : le fermer n'arrête pas la réponse, qui est
// retrouvée à la lecture suivante de la conversation.

import { createEventStream, defineEventHandler, setResponseHeader } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../../utils/db'
import { queryValidated } from '../../../../utils/http'
import { assistantCall, assistantRoute } from '../../../../assistant/http'
import { streamState } from '../../../../assistant/conversations'

const StreamQuery = z.strictObject({ message: z.coerce.number().int().positive() })
const POLL_MS = 250
const MAX_MS = 6 * 60_000

export default defineEventHandler(async (event) => {
  const { user, id } = assistantRoute(event)
  const q = queryValidated(event, StreamQuery)
  const pool = getPool()
  let state = await assistantCall(() => streamState(pool, user, id, q.message))
  // nginx : pas de mise en tampon, le texte arrive tel qu'il est produit.
  setResponseHeader(event, 'x-accel-buffering', 'no')
  setResponseHeader(event, 'cache-control', 'no-store')
  const stream = createEventStream(event)
  let closed = false
  stream.onClosed(() => {
    closed = true
  })
  const push = (name: string, data: unknown) => stream.push({ event: name, data: JSON.stringify(data) })
  void (async () => {
    const deadline = Date.now() + MAX_MS
    let last: string | null = null
    try {
      while (!closed) {
        if (state.state === 'done') {
          await push('done', { message: state.message })
          break
        }
        if (state.state === 'failed') {
          await push('failed', { error: state.error })
          break
        }
        const text = state.state === 'running' ? state.partial : ''
        if (text !== last) {
          last = text
          await push(state.state === 'running' ? 'partial' : 'state', state.state === 'running' ? { text } : { state: 'queued' })
        }
        if (Date.now() > deadline) {
          await push('failed', { error: 'timeout' })
          break
        }
        await new Promise(resolve => setTimeout(resolve, POLL_MS))
        state = await streamState(pool, user, id, q.message)
      }
    }
    catch {
      if (!closed) await push('failed', { error: 'internal' }).catch(() => {})
    }
    await stream.close().catch(() => {})
  })()
  return stream.send()
})
