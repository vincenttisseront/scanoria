// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (B, contrat 56) : passe de cohérence de la connexion unique des modules
// avec le fournisseur OIDC actif (retiré, changé, module réinstallé), une fois
// la console prête. Désactivable en test par NUXT_SSO_INTERVAL_MS=0.

import { getPool } from '../utils/db'
import { getConfig } from '../utils/config'
import { consoleReady } from '../utils/runtime'
import { ssoReconcile } from '../sso/service'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_SSO_INTERVAL_MS ?? 120_000)
  const every = Number.isFinite(raw) ? raw : 120_000
  if (every <= 0) return
  let busy = false
  const tick = async () => {
    if (busy || !consoleReady()) return
    busy = true
    try {
      await ssoReconcile(getPool(), getConfig())
    }
    catch (e) {
      console.error(`[sso] ${(e as Error).message}`)
    }
    finally {
      busy = false
    }
  }
  const timer = setInterval(() => void tick(), Math.max(10_000, every))
  timer.unref()
  nitroApp.hooks.hook('close', () => {
    clearInterval(timer)
  })
})
