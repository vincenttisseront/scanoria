// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier E) : en-tête Content-Security-Policy de chaque page HTML de la
// console, calculé sur la page servie (server/utils/csp.ts). Les réponses de
// l'API (JSON) ne sont pas concernées.

import { setCspHeader } from '../utils/csp'

export default defineNitroPlugin((nitroApp) => {
  nitroApp.hooks.hook('render:response', setCspHeader)
})
