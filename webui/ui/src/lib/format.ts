// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Formats d'affichage selon la langue (même rendu que useFormat côté Vue).

import { useMemo } from 'react'
import { useI18n } from './i18n'

export function useFormat() {
  const { locale, t } = useI18n()
  return useMemo(() => {
    const tag = locale === 'en' ? 'en-GB' : 'fr-FR'
    return {
      date(iso: string | null | undefined): string {
        if (!iso) return t('common.never')
        const d = new Date(iso)
        if (Number.isNaN(d.getTime())) return iso
        return new Intl.DateTimeFormat(tag, { dateStyle: 'medium', timeStyle: 'short' }).format(d)
      },
      /** Durée écoulée depuis une date (« il y a 5 minutes »), dans la langue de l'utilisateur. */
      ago(iso: string | null | undefined, now = Date.now()): string {
        if (!iso) return t('common.never')
        const then = Date.parse(iso)
        if (Number.isNaN(then)) return iso
        const seconds = Math.round((then - now) / 1000)
        const rtf = new Intl.RelativeTimeFormat(tag, { numeric: 'auto' })
        const abs = Math.abs(seconds)
        if (abs < 60) return rtf.format(0, 'second')
        if (abs < 3600) return rtf.format(Math.trunc(seconds / 60), 'minute')
        if (abs < 86_400) return rtf.format(Math.trunc(seconds / 3600), 'hour')
        return rtf.format(Math.trunc(seconds / 86_400), 'day')
      },
      /** Taille en gigaoctets depuis des mégaoctets, une décimale sous 100 Go. */
      gb(mb: number): string {
        const value = mb / 1024
        return new Intl.NumberFormat(tag, { maximumFractionDigits: value < 100 ? 1 : 0 }).format(value)
      },
      /** Nombre entier avec le séparateur de milliers de la langue. */
      count(n: number): string {
        return new Intl.NumberFormat(tag).format(n)
      },
      /** Empreinte hexadécimale lisible : groupes de deux caractères. */
      fingerprint(hex: string | null | undefined): string {
        return hex ? (hex.match(/.{2}/g) ?? []).join(':').toUpperCase() : '—'
      },
    }
  }, [locale, t])
}
