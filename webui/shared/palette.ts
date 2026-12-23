// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Palette de commandes : raccourcis « g » puis une lettre et éléments
// récents ouverts depuis la palette, gardés dans ce navigateur seulement
// (préférence locale, jamais envoyée au serveur ; absente en navigation
// privée sans conséquence). Les récents sont rattachés au compte qui les a
// ouverts et effacés à la déconnexion : un autre compte du même navigateur
// ne les voit jamais.

export const GO_SHORTCUTS = [
  { key: 'd', to: '/' },
  { key: 'p', to: '/projects' },
  { key: 'a', to: '/scans' },
  { key: 'r', to: '/findings' },
  { key: 'c', to: '/catalog' },
] as const

export interface RecentEntry {
  kind: 'project' | 'scan' | 'finding'
  label: string
  suffix?: string
  to: string
}

const KEY = 'scanoria.palette.recent'
export const RECENT_MAX = 5
const KINDS = new Set(['project', 'scan', 'finding'])
const INTERNAL_PATH = /^\/(?![/\\])[^\\]*$/

function valid(e: unknown): e is RecentEntry {
  if (!e || typeof e !== 'object') return false
  const r = e as Record<string, unknown>
  return KINDS.has(String(r.kind)) && typeof r.label === 'string' && typeof r.to === 'string'
    // Chemins internes seulement : jamais d'adresse externe relue du stockage
    // (« //hôte », et « /\\hôte » que le navigateur lit comme « //hôte »).
    && INTERNAL_PATH.test(r.to)
    && (r.suffix === undefined || typeof r.suffix === 'string')
}

export function readRecents(user: number | undefined): RecentEntry[] {
  if (user === undefined) return []
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? 'null') as { user?: unknown, items?: unknown } | null
    return raw?.user === user && Array.isArray(raw.items) ? raw.items.filter(valid).slice(0, RECENT_MAX) : []
  }
  catch {
    return []
  }
}

export function rememberRecent(user: number | undefined, entry: RecentEntry): void {
  if (user === undefined) return
  const clean: RecentEntry = { kind: entry.kind, label: entry.label.slice(0, 200), to: entry.to, ...(entry.suffix ? { suffix: entry.suffix.slice(0, 200) } : {}) }
  if (!valid(clean)) return
  const items = [clean, ...readRecents(user).filter(r => r.to !== clean.to)].slice(0, RECENT_MAX)
  try {
    localStorage.setItem(KEY, JSON.stringify({ user, items }))
  }
  catch {
    // mémorisation indisponible : sans conséquence
  }
}

/** Déconnexion ou session expirée : les récents du compte sont effacés. */
export function clearRecents(): void {
  try {
    localStorage.removeItem(KEY)
  }
  catch {
    // sans conséquence
  }
}
