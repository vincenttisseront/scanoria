// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (D, J10) : flux du journal d'audit vers les canaux syslog qui l'ont
// demandé, toutes les 10 s une fois la console prête. Après une erreur, le
// canal attend avec recul (10 s, 20 s… 10 min) ; le curseur garantit la
// reprise à la première ligne non transmise.
// Désactivable en test par NUXT_NOTIFY_INTERVAL_MS=0 (comme les notifications).

import { getPool } from '../utils/db'
import { consoleReady } from '../utils/runtime'
import { auditStreamTick } from '../notify/audit-syslog'
import { sendSyslogFrames } from '../notify/outbound'
import { appliancePolicy } from '../notify/native'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_NOTIFY_INTERVAL_MS ?? 5_000)
  if (!Number.isFinite(raw) || raw <= 0) return
  let running = false
  let wait = 0
  let skip = 0
  const timer = setInterval(() => {
    if (!consoleReady() || running) return
    if (skip > 0) {
      skip -= 1
      return
    }
    running = true
    auditStreamTick(getPool(), { send: sendSyslogFrames, policy: appliancePolicy, hostname: async () => (await appliancePolicy()).fqdn })
      .then((r) => {
        wait = r.errors ? Math.min(60, Math.max(1, wait * 2)) : 0
        skip = wait
        if (r.sent) console.log(`[syslog] audit lines sent: ${r.sent}`)
      })
      .catch((err: unknown) => console.error('[syslog] audit pass error:', (err as Error).message))
      .finally(() => {
        running = false
      })
  }, 10_000)
  timer.unref()
  nitroApp.hooks.hook('close', () => clearInterval(timer))
})
