// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/auth/oidc/callback (public) : retour du fournisseur OIDC (URI de
// redirection à déclarer chez lui). Parcours à usage unique ; voir
// server/auth/oidc-flow.ts. Toujours une redirection vers la console.

import { defineEventHandler, sendRedirect } from 'h3'
import { finishOidc } from '../../../auth/oidc-flow'

export default defineEventHandler(async (event) => {
  let to: string
  try {
    to = await finishOidc(event)
  }
  catch {
    to = '/login?sso=error'
  }
  return sendRedirect(event, to, 302)
})
