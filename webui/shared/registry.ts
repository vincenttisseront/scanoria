// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (W9) : signaux des registres d'une version de paquet, lus par le
// helper dans la même réponse que sa date de publication (pkgdates.py) et
// gardés par purl (table package_signals). Information par défaut : la règle
// de gate registry_signals_block, fausse par défaut, rend bloquants les seuls
// signaux de compromission ou de retrait (BLOCKING_SIGNALS) ; une dépréciation
// ou un dépôt archivé restent toujours informatifs.

export const REGISTRY_SIGNALS = ['yanked', 'deprecated', 'publisher_changed', 'provenance_lost', 'archived', 'quarantined'] as const
export type RegistrySignal = (typeof REGISTRY_SIGNALS)[number]

/** Signaux comptés par registry_signals_block : version retirée, quarantaine, éditeur changé, provenance perdue. */
export const BLOCKING_SIGNALS: readonly RegistrySignal[] = ['yanked', 'quarantined', 'publisher_changed', 'provenance_lost']

const DETAIL_KEYS = ['reason', 'message', 'replacement', 'from', 'to', 'previous', 'source'] as const
export type SignalDetail = Partial<Record<(typeof DETAIL_KEYS)[number], string>>
export type RegistrySignals = Partial<Record<RegistrySignal, SignalDetail>>

const REPO_RE = /^github\.com\/[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9._-]{1,100}$/
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/

/** Dépôt « github.com/propriétaire/nom » validé, ou null (jamais « . » ni « .. »). */
export function cleanRepo(v: unknown): string | null {
  if (typeof v !== 'string' || !REPO_RE.test(v)) return null
  const name = v.split('/')[2]
  return name === '.' || name === '..' ? null : v
}

/**
 * Signaux bien formés d'une sortie du helper (ou d'une ligne de la base) :
 * clés connues, détails textuels courts sans caractère de contrôle. null si
 * la valeur n'est pas un objet (signaux inconnus).
 */
export function cleanSignals(v: unknown): RegistrySignals | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null
  const out: RegistrySignals = {}
  for (const k of REGISTRY_SIGNALS) {
    const d = (v as Record<string, unknown>)[k]
    if (!d || typeof d !== 'object' || Array.isArray(d)) continue
    const detail: SignalDetail = {}
    for (const dk of DETAIL_KEYS) {
      const x = (d as Record<string, unknown>)[dk]
      if (typeof x === 'string' && x.length > 0 && x.length <= 300 && !CONTROL_RE.test(x)) detail[dk] = x
    }
    out[k] = detail
  }
  return out
}

/** Signaux présents, dans l'ordre de REGISTRY_SIGNALS. */
export function signalKinds(s: RegistrySignals | null | undefined): RegistrySignal[] {
  return s ? REGISTRY_SIGNALS.filter(k => k in s) : []
}

/** Signaux qui bloquent quand registry_signals_block est vrai. */
export function blockingKinds(s: RegistrySignals | null | undefined): RegistrySignal[] {
  return signalKinds(s).filter(k => BLOCKING_SIGNALS.includes(k))
}
