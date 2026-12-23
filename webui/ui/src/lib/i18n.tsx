// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Textes de l'application React : les mêmes fichiers que la console Vue
// (i18n/locales/fr.ts et en.ts), source unique pendant la migration. Même
// syntaxe d'insertion que vue-i18n : {nom}. Même cookie de langue
// (scanoria_locale) : la langue suit l'utilisateur d'une interface à l'autre.

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { InternationalizationProvider } from '@astryxdesign/core/i18n'
import astryxFr from '@astryxdesign/core/locales/fr-FR.generated.js'
import fr from '#locales/fr'
import en from '#locales/en'

export type Locale = 'fr' | 'en'
type Messages = Record<string, unknown>
const MESSAGES: Record<Locale, Messages> = { fr: fr as Messages, en: en as Messages }
export const LOCALES: { code: Locale, name: string }[] = [
  { code: 'fr', name: 'Français' },
  { code: 'en', name: 'English' },
]
const COOKIE = 'scanoria_locale'

function lookup(messages: Messages, key: string): string | undefined {
  let cur: unknown = messages
  for (const part of key.split('.')) {
    if (!cur || typeof cur !== 'object') return undefined
    cur = (cur as Record<string, unknown>)[part]
  }
  return typeof cur === 'string' ? cur : undefined
}

/** Remplace {nom} par la valeur fournie ; une clé absente reste telle quelle. */
export function interpolate(text: string, params?: Record<string, unknown>): string {
  if (!params) return text
  return text.replace(/\{(\w+)\}/g, (all, name: string) => (name in params ? String(params[name]) : all))
}

export function translate(locale: Locale, key: string, params?: Record<string, unknown>): string {
  const text = lookup(MESSAGES[locale], key) ?? lookup(MESSAGES.fr, key)
  return text === undefined ? key : interpolate(text, params)
}

/**
 * Texte accordé en nombre : la clé porte les formes « one » et « other »
 * (règles de la langue : 0 et 1 au singulier en français, 1 seul en anglais),
 * ou un texte unique. {count} vaut le nombre.
 */
export function translatePlural(locale: Locale, key: string, count: number, params?: Record<string, unknown>): string {
  const form = new Intl.PluralRules(locale).select(count)
  const all = { ...params, count }
  for (const candidate of [`${key}.${form}`, `${key}.other`]) {
    const text = lookup(MESSAGES[locale], candidate) ?? lookup(MESSAGES.fr, candidate)
    if (text !== undefined) return interpolate(text, all)
  }
  return translate(locale, key, all)
}

export function readLocaleCookie(): Locale | null {
  if (typeof document === 'undefined') return null
  const m = document.cookie.match(/(?:^|;\s*)scanoria_locale=(fr|en)(?:;|$)/)
  return (m?.[1] as Locale | undefined) ?? null
}

function writeLocaleCookie(locale: Locale): void {
  // Comme @nuxtjs/i18n côté Vue : un an, HTTPS seulement (1.0, E).
  document.cookie = `${COOKIE}=${locale}; path=/; max-age=31536000; samesite=lax; secure`
}

export function initialLocale(): Locale {
  const saved = readLocaleCookie()
  if (saved) return saved
  const nav = typeof navigator === 'undefined' ? '' : navigator.language
  return nav.toLowerCase().startsWith('en') ? 'en' : 'fr'
}

interface I18n {
  locale: Locale
  setLocale: (l: Locale) => void
  t: (key: string, params?: Record<string, unknown>) => string
  /** Comme t, accordé en nombre (formes one et other de la clé). */
  tn: (key: string, count: number, params?: Record<string, unknown>) => string
  te: (key: string) => boolean
}

const Ctx = createContext<I18n | null>(null)

export function I18nProvider({ children, locale: forced }: { children: ReactNode, locale?: Locale }) {
  const [locale, setLocaleState] = useState<Locale>(() => forced ?? initialLocale())
  const setLocale = useCallback((l: Locale) => {
    setLocaleState(l)
    try {
      writeLocaleCookie(l)
    }
    catch {
      // cookie refusé : la langue vaut pour cette page seulement
    }
  }, [])
  useEffect(() => {
    document.documentElement.lang = locale
  }, [locale])
  const value = useMemo<I18n>(() => ({
    locale,
    setLocale,
    t: (key, params) => translate(locale, key, params),
    tn: (key, count, params) => translatePlural(locale, key, count, params),
    te: key => lookup(MESSAGES[locale], key) !== undefined,
  }), [locale, setLocale])
  // Textes propres aux composants Astryx (« Aller au contenu »…) dans la même langue.
  return (
    <Ctx.Provider value={value}>
      <InternationalizationProvider locale={locale === 'fr' ? 'fr-FR' : 'en'} messages={{ 'fr-FR': astryxFr }}>
        {children}
      </InternationalizationProvider>
    </Ctx.Provider>
  )
}

export function useI18n(): I18n {
  const v = useContext(Ctx)
  if (!v) throw new Error('useI18n hors de I18nProvider')
  return v
}
