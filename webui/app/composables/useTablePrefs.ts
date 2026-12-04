// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Préférences d'une table propres au navigateur (donc à la personne) :
// colonnes masquées et largeurs choisies à la souris. Rien n'est enregistré
// tant que la personne n'a rien changé, et une valeur illisible est ignorée.

export interface TablePrefs {
  hidden: string[]
  widths: Record<string, number>
}

export const TABLE_MIN_WIDTH = 72
export const TABLE_MAX_WIDTH = 1200

function storageKey(key: string): string {
  return `scanoria.table.${key}`
}

/** Relit les préférences enregistrées ; null si aucune ou illisibles. */
export function readTablePrefs(key: string): TablePrefs | null {
  try {
    const raw = localStorage.getItem(storageKey(key))
    if (!raw) return null
    const value = JSON.parse(raw) as Partial<TablePrefs>
    const hidden = Array.isArray(value.hidden) ? value.hidden.filter((v): v is string => typeof v === 'string') : []
    const widths: Record<string, number> = {}
    if (value.widths && typeof value.widths === 'object') {
      for (const [id, w] of Object.entries(value.widths)) {
        if (typeof w === 'number' && Number.isFinite(w)) widths[id] = Math.round(Math.min(TABLE_MAX_WIDTH, Math.max(TABLE_MIN_WIDTH, w)))
      }
    }
    return { hidden, widths }
  }
  catch {
    return null
  }
}

export function writeTablePrefs(key: string, prefs: TablePrefs | null): void {
  try {
    if (prefs) localStorage.setItem(storageKey(key), JSON.stringify(prefs))
    else localStorage.removeItem(storageKey(key))
  }
  catch {
    // mémorisation indisponible (navigation privée…) : sans conséquence
  }
}
