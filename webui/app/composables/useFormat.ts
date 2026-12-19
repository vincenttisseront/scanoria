// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Formats d'affichage selon la langue de la console.

export function useFormat() {
  const { locale, t } = useI18n()

  function date(iso: string | null | undefined): string {
    if (!iso) return t('common.never')
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return iso
    return new Intl.DateTimeFormat(locale.value === 'en' ? 'en-GB' : 'fr-FR', {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(d)
  }

  /** Jour seul ; une date sans heure (AAAA-MM-JJ) est lue telle quelle, sans décalage de fuseau. */
  function day(iso: string | null | undefined): string {
    if (!iso) return t('common.never')
    const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(iso)
    const d = new Date(dateOnly ? `${iso}T12:00:00Z` : iso)
    if (Number.isNaN(d.getTime())) return iso
    return new Intl.DateTimeFormat(locale.value === 'en' ? 'en-GB' : 'fr-FR', {
      dateStyle: 'medium',
      ...(dateOnly ? { timeZone: 'UTC' } : {}),
    }).format(d)
  }

  function gb(mb: number | null | undefined): string {
    if (typeof mb !== 'number') return '?'
    return (mb / 1024).toLocaleString(locale.value === 'en' ? 'en-GB' : 'fr-FR', { maximumFractionDigits: 1 })
  }

  /** Empreinte hexadécimale lisible : groupes de deux caractères. */
  function fingerprint(hex: string | null | undefined): string {
    return hex ? (hex.match(/.{2}/g) ?? []).join(':').toUpperCase() : '—'
  }

  /** Durée lisible : « 45 s », « 3 min 05 s », « 1 h 02 min ». */
  function duration(ms: number | null | undefined): string {
    if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) return '—'
    const s = Math.floor(ms / 1000)
    const pad = (n: number) => String(n).padStart(2, '0')
    if (s < 60) return t('catalog.progress.units.s', { n: s })
    if (s < 3600) return t('catalog.progress.units.min', { m: Math.floor(s / 60), s: pad(s % 60) })
    return t('catalog.progress.units.h', { h: Math.floor(s / 3600), m: pad(Math.floor((s % 3600) / 60)) })
  }

  /** Heure seule (journal d'une opération). */
  function time(iso: string | null | undefined): string {
    if (!iso) return ''
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return iso
    return new Intl.DateTimeFormat(locale.value === 'en' ? 'en-GB' : 'fr-FR', { timeStyle: 'medium' }).format(d)
  }

  return { date, day, gb, fingerprint, duration, time }
}
