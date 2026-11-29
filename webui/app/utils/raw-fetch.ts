// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// $fetch sans typage par route. Avec près de 300 routes, l'union des routes
// typées de Nitro dépasse la profondeur que TypeScript sait comparer (TS2589,
// TS2321) dès qu'une route est ajoutée ; les réponses sont typées à l'appel.

type Untyped = (url: string, opts?: Record<string, unknown>) => Promise<unknown>

/** Résolu à chaque appel : un $fetch remplacé (tests) est pris en compte. */
export function rawFetch<T = unknown>(url: string, opts?: Record<string, unknown>): Promise<T> {
  return ($fetch as unknown as Untyped)(url, opts) as Promise<T>
}
