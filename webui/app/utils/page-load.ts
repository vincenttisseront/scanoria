// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chargement complet d'une page (pages migrées vers React) ; remplacé dans les tests.

export const pageLoad = {
  assign: (href: string): void => window.location.assign(href),
}
