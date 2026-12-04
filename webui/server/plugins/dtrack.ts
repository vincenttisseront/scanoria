// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1 : pilotage automatique de Dependency-Track (principe 8). Toutes les
// heures, synchronisation de l'état publié ; chaque jour, nettoyage des projets
// orphelins et des anciennes versions. Rien tant que le module n'est pas
// installé, sain et actif. Désactivable en test par NUXT_DTRACK_INTERVAL_MS=0.

import { getPool } from '../utils/db'
import { getConfig } from '../utils/config'
import { consoleReady } from '../utils/runtime'
import { dtrackTick } from '../dtrack'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_DTRACK_INTERVAL_MS ?? 300_000)
  const every = Number.isFinite(raw) ? raw : 300_000
  if (every <= 0) return
  let busy = false
  const tick = async () => {
    if (busy || !consoleReady()) return
    busy = true
    try {
      await dtrackTick(getPool(), getConfig())
    }
    catch (e) {
      console.error(`[dtrack] ${(e as Error).message}`)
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
