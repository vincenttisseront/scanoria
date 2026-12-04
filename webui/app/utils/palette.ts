// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Palette de commandes : raccourcis « g » puis une lettre et éléments
// récents ouverts depuis la palette, gardés dans ce navigateur seulement
// (préférence locale, jamais envoyée au serveur ; absente en navigation
// privée sans conséquence).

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

function valid(e: unknown): e is RecentEntry {
  if (!e || typeof e !== 'object') return false
  const r = e as Record<string, unknown>
  return KINDS.has(String(r.kind)) && typeof r.label === 'string' && typeof r.to === 'string'
    // Chemins internes seulement : jamais d'adresse externe relue du stockage.
    && r.to.startsWith('/') && !r.to.startsWith('//')
    && (r.suffix === undefined || typeof r.suffix === 'string')
}

export function readRecents(): RecentEntry[] {
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(KEY) ?? '[]')
    return Array.isArray(raw) ? raw.filter(valid).slice(0, RECENT_MAX) : []
  }
  catch {
    return []
  }
}

export function rememberRecent(entry: RecentEntry): void {
  const clean: RecentEntry = { kind: entry.kind, label: entry.label.slice(0, 200), to: entry.to, ...(entry.suffix ? { suffix: entry.suffix.slice(0, 200) } : {}) }
  if (!valid(clean)) return
  const next = [clean, ...readRecents().filter(r => r.to !== clean.to)].slice(0, RECENT_MAX)
  try {
    localStorage.setItem(KEY, JSON.stringify(next))
  }
  catch {
    // mémorisation indisponible : sans conséquence
  }
}
