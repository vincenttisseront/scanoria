// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (C, F15) : passe des catalogues privés (résultats du helper, alertes,
// rafraîchissement quotidien des index à adresse HTTPS), une fois la console
// prête. Désactivable en test par NUXT_PRIVATE_CATALOGS_INTERVAL_MS=0.

import { getPool } from '../utils/db'
import { getConfig } from '../utils/config'
import { consoleReady } from '../utils/runtime'
import { privateCatalogsPass } from '../catalog-private/service'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_PRIVATE_CATALOGS_INTERVAL_MS ?? 30_000)
  const every = Number.isFinite(raw) ? raw : 30_000
  if (every <= 0) return
  let busy = false
  const tick = async () => {
    if (busy || !consoleReady()) return
    busy = true
    try {
      await privateCatalogsPass(getPool(), getConfig())
    }
    catch (e) {
      console.error(`[private-catalogs] ${(e as Error).message}`)
    }
    finally {
      busy = false
    }
  }
  const timer = setInterval(() => void tick(), Math.max(5_000, every))
  timer.unref()
  nitroApp.hooks.hook('close', () => {
    clearInterval(timer)
  })
})
