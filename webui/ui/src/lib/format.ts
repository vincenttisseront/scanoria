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
      /** Empreinte hexadécimale lisible : groupes de deux caractères. */
      fingerprint(hex: string | null | undefined): string {
        return hex ? (hex.match(/.{2}/g) ?? []).join(':').toUpperCase() : '—'
      },
    }
  }, [locale, t])
}
