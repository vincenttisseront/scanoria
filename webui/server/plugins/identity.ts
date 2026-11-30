// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : synchronisation quotidienne des comptes LDAP (sans
// réglage, principe 8), première passe 15 minutes après le démarrage.
// Désactivable en test par NUXT_IDENTITY_SYNC_MS=0.

import { getPool } from '../utils/db'
import { consoleReady } from '../utils/runtime'
import { SYNC_EVERY_MS, syncDirectories } from '../auth/sync'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_IDENTITY_SYNC_MS ?? SYNC_EVERY_MS)
  const every = Number.isFinite(raw) ? raw : SYNC_EVERY_MS
  if (every <= 0) return
  let busy = false
  const tick = async () => {
    if (busy || !consoleReady()) return
    busy = true
    try {
      for (const r of await syncDirectories(getPool())) {
        if (r.error || r.deactivated || r.revoked || r.roles) console.warn(`[identity] ${r.provider}: checked ${r.checked}, deactivated ${r.deactivated}, revoked ${r.revoked}, roles ${r.roles}${r.error ? `, ${r.error}` : ''}`)
      }
    }
    catch {
      // Base momentanément indisponible : la passe suivante reprendra.
    }
    finally {
      busy = false
    }
  }
  const first = setTimeout(() => void tick(), Math.min(15 * 60_000, every))
  const timer = setInterval(() => void tick(), Math.max(60_000, every))
  first.unref()
  timer.unref()
  nitroApp.hooks.hook('close', () => {
    clearTimeout(first)
    clearInterval(timer)
  })
})
