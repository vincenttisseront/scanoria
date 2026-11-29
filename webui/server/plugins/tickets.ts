// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.9 (B) : passe périodique des tickets synchronisés (H9, I26), une fois la
// console prête (migrations appliquées). Toutes les minutes par défaut ; une
// passe ne chevauche jamais la précédente. Désactivable en test par
// NUXT_TICKETS_INTERVAL_MS=0.

import { getPool } from '../utils/db'
import { consoleReady } from '../utils/runtime'
import { ticketsPass } from '../tickets/sync'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_TICKETS_INTERVAL_MS ?? 60_000)
  const every = Number.isFinite(raw) ? raw : 60_000
  if (every <= 0) return
  let busy = false
  const tick = async () => {
    if (busy || !consoleReady()) return
    busy = true
    try {
      await ticketsPass(getPool())
    }
    catch {
      // Base momentanément indisponible : la passe suivante reprendra.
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
