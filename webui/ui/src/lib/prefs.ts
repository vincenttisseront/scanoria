// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Préférences d'affichage propres au navigateur, partagées avec la console
// Vue : thème (clé « nuxt-color-mode » du module color-mode) et densité
// (clé « scanoria.density »). Défauts : thème du système, densité confortable.

export type ThemeMode = 'system' | 'light' | 'dark'
export type Density = 'comfortable' | 'compact'

const THEME_KEY = 'nuxt-color-mode'
const DENSITY_KEY = 'scanoria.density'

function read(key: string): string | null {
  try {
    return localStorage.getItem(key)
  }
  catch {
    return null
  }
}

function write(key: string, value: string): void {
  try {
    localStorage.setItem(key, value)
  }
  catch {
    // mémorisation indisponible (navigation privée…) : sans conséquence
  }
}

export function readTheme(): ThemeMode {
  const v = read(THEME_KEY)
  return v === 'light' || v === 'dark' ? v : 'system'
}

export function saveTheme(mode: ThemeMode): void {
  write(THEME_KEY, mode)
}

export function readDensity(): Density {
  return read(DENSITY_KEY) === 'compact' ? 'compact' : 'comfortable'
}

export function saveDensity(value: Density): void {
  write(DENSITY_KEY, value)
}
