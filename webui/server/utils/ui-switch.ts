// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aiguillage entre les deux interfaces pendant la migration vers React : une
// page déjà migrée (shared/ui-routes.ts) reçoit la page HTML de l'application
// React, construite par Vite dans .ui-dist. Toutes les autres adresses suivent
// leur chemin habituel (API, fichiers, application Vue). La politique de
// sécurité du contenu est celle de la page Vue (utils/csp.ts).

import { defineEventHandler, setResponseHeaders, type EventHandler } from 'h3'
import { isReactRoute } from '#shared/ui-routes'
import { consoleCsp } from './csp'

/** Page HTML de l'application React, ou null quand elle n'a pas été construite. */
export type ReactPageReader = () => Promise<string | null>

export function createUiSwitch(readPage: ReactPageReader, opts: { cache?: boolean } = {}): EventHandler {
  let cached: string | null = null
  return defineEventHandler(async (event) => {
    if (event.method !== 'GET' && event.method !== 'HEAD') return
    const path = event.path
    if (path.startsWith('/api/') || path.startsWith('/_') || !isReactRoute(path)) return
    const html = (opts.cache && cached) || await readPage()
    if (!html) return // application React absente (développement sans construction) : page Vue
    if (opts.cache) cached = html
    setResponseHeaders(event, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'content-security-policy': consoleCsp(html),
    })
    return event.method === 'HEAD' ? '' : html
  })
}
