// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P1 (1.2) : zones du chemin critique d'un projet (docs/CHEMIN-CRITIQUE.md).
// Partagé entre la console (affichage) et le serveur (calcul, API).

export const CRITICAL_ZONES = ['Z1', 'Z2', 'Z3', 'Z4', 'Z5', 'Z6', 'Z7', 'Z8'] as const
export type CriticalZone = typeof CRITICAL_ZONES[number]

/** Score de criticité d'un résultat : 0 hors zone, 1 dépendance importée, 2 en zone, 3 secret de livraison ; null = indéterminé. */
export type CriticalScore = 0 | 1 | 2 | 3 | null

export function isCriticalZone(v: unknown): v is CriticalZone {
  return typeof v === 'string' && (CRITICAL_ZONES as readonly string[]).includes(v)
}

/**
 * P3 (1.2.2) : chaînes toxiques (docs/CHEMIN-CRITIQUE.md § 3.3). Une chaîne
 * réunit des signaux qui, ensemble, rendent un résultat exploitable : elle
 * est rattachée au résultat qui la porte, sans changer sa gravité.
 */
export const CRITICAL_CHAINS = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'] as const
export type CriticalChain = typeof CRITICAL_CHAINS[number]

export function isCriticalChain(v: unknown): v is CriticalChain {
  return typeof v === 'string' && (CRITICAL_CHAINS as readonly string[]).includes(v)
}
