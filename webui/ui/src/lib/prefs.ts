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

/** Densité compacte : texte de base à 14 px, comme html.density-compact côté Vue (main.css). */
export function applyDensity(value: Density): void {
  document.documentElement.style.fontSize = value === 'compact' ? '87.5%' : ''
}

export function saveDensity(value: Density): void {
  write(DENSITY_KEY, value)
}

// Menu replié ou non : même cookie que la barre latérale de la console Vue
// (UDashboardSidebar id="menu"), pour garder l'état d'une interface à l'autre.
const SIDEBAR_COOKIE = 'dashboard-sidebar-menu'

function readSidebar(): { size?: unknown, collapsed?: unknown } {
  const raw = document.cookie.split('; ').find(c => c.startsWith(`${SIDEBAR_COOKIE}=`))?.slice(SIDEBAR_COOKIE.length + 1)
  try {
    return (JSON.parse(decodeURIComponent(raw ?? '')) as ReturnType<typeof readSidebar> | null) ?? {}
  }
  catch {
    return {}
  }
}

export function readSidebarCollapsed(): boolean {
  return readSidebar().collapsed === true
}

/** Garde la largeur choisie dans la console Vue ; 15 % par défaut. */
export function saveSidebarCollapsed(collapsed: boolean): void {
  document.cookie = `${SIDEBAR_COOKIE}=${encodeURIComponent(JSON.stringify({ size: 15, ...readSidebar(), collapsed }))}; path=/; samesite=lax; secure`
}
