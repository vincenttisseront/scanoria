// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.9 (A) : processus de fond des notifications (F10, contrat 43) et du
// rapport mensuel (F10, I20), une fois la console prête (migrations
// appliquées). Envois échus toutes les 5 s (et dès qu'un événement arrive),
// relevé des événements, rapport mensuel et résumé de veille (W18) chaque minute.
// Désactivable en test par NUXT_NOTIFY_INTERVAL_MS=0.

import { getPool } from '../utils/db'
import { consoleReady } from '../utils/runtime'
import { onNotifyWake } from '../notify/index'
import { deliverDue } from '../notify/sender'
import { notifyTick, registerNotifyListeners } from '../notify/events'
import { monthlyReportTick } from '../reports/tick'
import { weeklyExportTick } from '../reports/weekly'
import { veilleDigestTick } from '../veille/digest'

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_NOTIFY_INTERVAL_MS ?? 5_000)
  const every = Number.isFinite(raw) ? raw : 5_000
  if (every <= 0) return
  registerNotifyListeners()
  let sending = false
  let again = false
  const send = async () => {
    if (!consoleReady()) return
    if (sending) {
      again = true
      return
    }
    sending = true
    try {
      do {
        again = false
        const r = await deliverDue(getPool())
        if (r.sent + r.failed + r.dead) console.log(`[notify] sent ${r.sent}, failed ${r.failed}, abandoned ${r.dead}`)
      } while (again)
    }
    catch (err) {
      console.error('[notify] pass error:', (err as Error).message)
    }
    finally {
      sending = false
    }
  }
  onNotifyWake(() => void send())
  let ticks = 0
  let ticking = false
  const tick = async () => {
    if (!consoleReady() || ticking) return
    ticking = true
    try {
      await notifyTick(getPool())
      await monthlyReportTick(getPool()).catch((e: unknown) => console.error('[reports] tick error:', (e as Error).message))
      await weeklyExportTick(getPool()).catch((e: unknown) => console.error('[reports] weekly tick error:', (e as Error).message))
      // 1.3.6 (W18) : résumé de veille de la semaine (lundi 7 h).
      await veilleDigestTick(getPool()).catch((e: unknown) => console.error('[veille] digest tick error:', (e as Error).message))
    }
    finally {
      ticking = false
    }
  }
  const timer = setInterval(() => {
    void send()
    if (ticks++ % Math.max(1, Math.round(60_000 / Math.max(1_000, every))) === 0) void tick()
  }, Math.max(1_000, every))
  timer.unref()
  nitroApp.hooks.hook('close', () => {
    clearInterval(timer)
    onNotifyWake(null)
  })
})
