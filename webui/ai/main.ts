// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Point d'entrée du service scanoria-ai (scanoria-ai.service), regroupé par
// scripts/bundle-services.mjs en .output/services/ai.mjs. Utilisateur
// scanoria-ai, sans privilège ; base par le socket local (authentification
// peer) ; configuration dans SCANORIA_AI_RUNTIME_DIR.

import pg from 'pg'
import { runLoop } from '../server/ai/runtime'

/** Version du lot, fixée par scripts/bundle-services.mjs (absente hors regroupement). */
declare const __SCANORIA_VERSION__: string | undefined
const version = typeof __SCANORIA_VERSION__ === 'string' && __SCANORIA_VERSION__ ? __SCANORIA_VERSION__ : null

const databaseUrl = process.env.SCANORIA_AI_DATABASE_URL || 'postgresql:///scanoria?host=/var/run/postgresql'
const runtimeDir = process.env.SCANORIA_AI_RUNTIME_DIR || '/run/scanoria-ai'

const pool = new pg.Pool({ connectionString: databaseUrl, max: 3, idleTimeoutMillis: 30_000, application_name: 'scanoria-ai' })
pool.on('error', err => console.error('[scanoria-ai] idle client error:', err.message))

const controller = new AbortController()
/**
 * Arrêt : la boucle s'arrête au prochain tour, mais un appel au serveur en
 * cours peut durer jusqu'à 20 min (premier mot attendu). Sans sortie forcée,
 * systemd tuait le service au bout de 90 s à chaque redémarrage ou mise à
 * jour. La tâche interrompue reste « running » et est remise en file au
 * démarrage suivant (recover).
 */
export const SHUTDOWN_GRACE_MS = 5000
for (const sig of ['SIGTERM', 'SIGINT'] as const) {
  process.on(sig, () => {
    controller.abort()
    setTimeout(() => {
      console.log('[scanoria-ai] call in progress at shutdown: task queued again at next start')
      void pool.end().finally(() => process.exit(0))
    }, SHUTDOWN_GRACE_MS).unref()
  })
}

runLoop({ db: pool, runtimeDir, version }, controller.signal)
  .then(() => pool.end())
  .then(() => process.exit(0))
  .catch((err: Error) => {
    console.error('[scanoria-ai] fatal:', err.message)
    process.exit(1)
  })
