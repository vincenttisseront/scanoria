// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Arrêt du service scanoria-ai (ai/main.ts) et version du lot. La boucle
// s'arrête au prochain tour, mais un appel au serveur en cours peut durer
// jusqu'à 20 min (premier mot attendu). Sans sortie forcée, systemd tuait le
// service au bout de 90 s à chaque redémarrage ou mise à jour. La tâche
// interrompue reste « running » et est remise en file au démarrage suivant
// (recover).

export const SHUTDOWN_GRACE_MS = 5000

/** Version fixée par scripts/bundle-services.mjs ; null hors regroupement. */
export function bundleVersion(value: unknown): string | null {
  return typeof value === 'string' && /^[0-9A-Za-z.+-]{1,40}$/.test(value) ? value : null
}

interface ProcessLike {
  on: (signal: 'SIGTERM' | 'SIGINT', handler: () => void) => unknown
  exit: (code: number) => unknown
}

/** SIGTERM / SIGINT : arrêt demandé à la boucle, puis sortie forcée après le délai de grâce. */
export function installShutdown(
  proc: ProcessLike, controller: AbortController, end: () => Promise<unknown>,
  log: (m: string) => void = m => console.log(`[scanoria-ai] ${m}`), graceMs = SHUTDOWN_GRACE_MS,
): void {
  for (const sig of ['SIGTERM', 'SIGINT'] as const) {
    proc.on(sig, () => {
      controller.abort()
      setTimeout(() => {
        log('call in progress at shutdown: task queued again at next start')
        void end().catch(() => {}).finally(() => proc.exit(0))
      }, graceMs).unref()
    })
  }
}
