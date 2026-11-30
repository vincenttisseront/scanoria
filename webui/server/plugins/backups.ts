// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (C) : relevé des sauvegardes en échec toutes les 5 minutes, pour la
// notification « backup.failed ». La santé, elle, est calculée à la lecture
// (GET /api/backups, bandeau du tableau de bord). Désactivable en test par
// NUXT_BACKUPS_INTERVAL_MS=0.

import { getPool } from '../utils/db'
import { consoleReady } from '../utils/runtime'
import { notifyBackupFailures } from '../backup/notify'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_BACKUPS_INTERVAL_MS ?? 300_000)
  const every = Number.isFinite(raw) ? raw : 300_000
  if (every <= 0) return
  let busy = false
  const tick = async () => {
    if (busy || !consoleReady()) return
    busy = true
    try {
      await notifyBackupFailures(getPool())
    }
    catch {
      // Base momentanément indisponible : le relevé suivant reprendra.
    }
    finally {
      busy = false
    }
  }
  const timer = setInterval(() => void tick(), Math.max(10_000, every))
  timer.unref()
  nitroApp.hooks.hook('close', () => clearInterval(timer))
})
