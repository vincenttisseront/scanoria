// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Réveil du passage des registres (0.10, B) après l'ajout d'un registre.

let listener: (() => void) | null = null

export function onRegistriesWake(fn: (() => void) | null): void {
  listener = fn
}

export function wakeRegistries(): void {
  listener?.()
}
