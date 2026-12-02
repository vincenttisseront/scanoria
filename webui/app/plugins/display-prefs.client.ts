// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Densité appliquée dès le chargement, avant le premier affichage.

export default defineNuxtPlugin(() => {
  applyDensity(useDisplayPrefs().density.value)
})
