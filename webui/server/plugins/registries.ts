// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (B, H10) : surveillance continue des registres déclarés, sans réglage
// (principe 8). Chaque registre est relu toutes les 6 heures (dépôts,
// étiquettes, empreintes) ; les nouvelles empreintes sont analysées avec le
// profil « conteneur ». Un passage ne chevauche jamais le précédent.
// Désactivable en test par NUXT_REGISTRIES_INTERVAL_MS=0.

import { getPool } from '../utils/db'
import { getConfig } from '../utils/config'
import { consoleReady } from '../utils/runtime'
import { discoveryPass } from '../registries/discover'
import { onRegistriesWake } from '../registries/wake'

const DISCOVERY_EVERY_MS = 6 * 3600_000

export default defineNitroPlugin((nitroApp) => {
  const raw = Number(process.env.NUXT_REGISTRIES_INTERVAL_MS ?? 60_000)
  const every = Number.isFinite(raw) ? raw : 60_000
  if (every <= 0) return
  let busy = false
  const tick = async () => {
    if (busy || !consoleReady()) return
    busy = true
    try {
      await discoveryPass(getPool(), { imagesDir: getConfig().imagesDir, everyMs: DISCOVERY_EVERY_MS, log: m => console.warn(m) })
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
  onRegistriesWake(() => void tick())
  nitroApp.hooks.hook('close', () => {
    clearInterval(timer)
    onRegistriesWake(null)
  })
})
