// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (B) : envoi des exports DefectDojo en file, sans réglage (principe 8).
// Une passe par minute, jamais deux à la fois ; sans module DefectDojo sain et
// actif, ou sans jeton, la passe ne fait rien. Désactivable en test par
// NUXT_DOJO_INTERVAL_MS=0.

import { getPool } from '../utils/db'
import { consoleReady } from '../utils/runtime'
import { exportPass } from '../dojo/export'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_DOJO_INTERVAL_MS ?? 60_000)
  const every = Number.isFinite(raw) ? raw : 60_000
  if (every <= 0) return
  let busy = false
  const tick = async () => {
    if (busy || !consoleReady()) return
    busy = true
    try {
      await exportPass(getPool(), { log: m => console.warn(m) })
    }
    catch {
      // Base ou jeton momentanément illisibles : la passe suivante reprendra.
    }
    finally {
      busy = false
    }
  }
  const timer = setInterval(() => void tick(), Math.max(10_000, every))
  timer.unref()
  nitroApp.hooks.hook('close', () => clearInterval(timer))
})
