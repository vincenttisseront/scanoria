// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Où part la durée des appels IA : diagnostic tiré des temps qu'Ollama rend
// avec chaque réponse (ai_calls.timings, migration 030). La file IA envoie une
// demande à la fois (CLAUDE.md § 3.5) et enchaîne sans pause : son débit est
// donc borné par la durée de chaque appel. Ce diagnostic dit si cette durée
// vient du serveur Ollama (prise en charge, chargement du modèle), de ce qui
// le précède (proxy, réseau), de la lecture de l'invite ou de la génération,
// pour que l'administrateur sache quoi régler et où. Aucun contenu.

import type { CallTimings } from './ollama'

export type ThroughputCause = 'ok' | 'server-wait' | 'outside' | 'prompt' | 'generation'

export interface ThroughputDiagnosis {
  /** Appels réussis retenus (ceux qui portent les temps d'Ollama). */
  calls: number
  /** Médianes en millisecondes. */
  first_ms: number
  wait_ms: number
  outside_ms: number
  prompt_ms: number
  eval_ms: number
  /** Vitesses médianes en jetons par seconde (null si inconnues). */
  prompt_tps: number | null
  eval_tps: number | null
  cause: ThroughputCause
}

/** Moins d'appels que cela : pas de diagnostic. */
export const THROUGHPUT_MIN_CALLS = 3
/** Premier jeton plus rapide que cela (médiane) : rien à signaler. */
export const THROUGHPUT_OK_FIRST_MS = 5000

function median(xs: number[]): number {
  if (!xs.length) return 0
  const s = [...xs].sort((a, b) => a - b)
  const m = Math.floor(s.length / 2)
  return Math.round(s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2)
}

/**
 * Décomposition d'un appel : wait = attente de prise en charge par Ollama et
 * chargement du modèle (load_duration, qui couvre les deux) ; outside = attente
 * avant Ollama (premier morceau mesuré par Scanoria, moins ce qu'Ollama a
 * compté ; à défaut, durée totale moins total_duration) ; prompt et eval tels
 * qu'Ollama les donne. null pour un appel sans temps de génération (embedding).
 */
export function splitCall(durationMs: number | null, t: CallTimings | null | undefined) {
  if (!t || t.eval_ms === undefined || t.load_ms === undefined || t.prompt_ms === undefined) return null
  const counted = t.load_ms + t.prompt_ms
  const outside = t.first_ms !== undefined
    ? Math.max(0, t.first_ms - counted)
    : durationMs !== null && t.server_ms !== undefined ? Math.max(0, durationMs - t.server_ms) : 0
  return {
    wait: t.load_ms,
    outside,
    prompt: t.prompt_ms,
    eval: t.eval_ms,
    first: t.first_ms ?? counted + outside,
    prompt_tps: t.prompt_tokens && t.prompt_ms > 0 ? t.prompt_tokens / (t.prompt_ms / 1000) : null,
    eval_tps: t.eval_tokens && t.eval_ms > 0 ? t.eval_tokens / (t.eval_ms / 1000) : null,
  }
}

/** Diagnostic des derniers appels réussis ; null tant qu'il y en a trop peu. */
export function diagnoseThroughput(rows: { duration_ms: number | null, timings: CallTimings | null }[]): ThroughputDiagnosis | null {
  const parts = rows.map(r => splitCall(r.duration_ms, r.timings)).filter((p): p is NonNullable<typeof p> => p !== null)
  if (parts.length < THROUGHPUT_MIN_CALLS) return null
  const m = {
    first: median(parts.map(p => p.first)),
    wait: median(parts.map(p => p.wait)),
    outside: median(parts.map(p => p.outside)),
    prompt: median(parts.map(p => p.prompt)),
    eval: median(parts.map(p => p.eval)),
  }
  const ptps = parts.map(p => p.prompt_tps).filter((x): x is number => x !== null)
  const etps = parts.map(p => p.eval_tps).filter((x): x is number => x !== null)
  let cause: ThroughputCause = 'ok'
  if (m.first >= THROUGHPUT_OK_FIRST_MS) {
    // Ce qui pèse le plus avant le premier jeton.
    const before: [ThroughputCause, number][] = [['server-wait', m.wait], ['outside', m.outside], ['prompt', m.prompt]]
    cause = before.sort((a, b) => b[1] - a[1])[0]![0]
  }
  else if (m.eval > 4 * Math.max(m.first, 1000) && etps.length && median(etps) < 5) {
    cause = 'generation'
  }
  return {
    calls: parts.length,
    first_ms: m.first,
    wait_ms: m.wait,
    outside_ms: m.outside,
    prompt_ms: m.prompt,
    eval_ms: m.eval,
    prompt_tps: ptps.length ? median(ptps) : null,
    eval_tps: etps.length ? median(etps) : null,
    cause,
  }
}
