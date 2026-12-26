// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Migration de la console vers React (1.2.7 et suivantes) : pages déjà servies
// par l'application React (webui/ui). Les autres restent dans l'application
// Vue jusqu'à leur migration. Une seule liste, lue par l'aiguillage du serveur
// (server/middleware/ui-switch.ts), par le routeur Vue (plugin ui-switch) et
// par le routeur React : passer d'une interface à l'autre recharge la page.
//
// Motif : chemin exact, ou segments « :param » pour un segment quelconque.

export const REACT_ROUTES = [
  '/',
  '/login',
  '/findings/reliability',
  '/findings/protections',
  '/findings/coverage',
  '/findings/variants',
  '/findings/proofs',
  '/findings/counter-review',
  '/system/about',
  '/help/glossary',
  '/system',
  '/system/tls',
  '/system/audit',
  '/system/severities',
  '/system/users',
  '/system/mcp',
  '/applications',
  '/applications/:id',
  '/oauth/consent',
] as const

function segments(path: string): string[] {
  return path.split('/').filter(Boolean)
}

/** Vrai quand le chemin (sans requête ni ancre) est servi par l'application React. */
export function isReactRoute(path: string): boolean {
  const clean = (path.split(/[?#]/)[0] ?? '').replace(/\/+$/, '') || '/'
  const got = segments(clean)
  return REACT_ROUTES.some((pattern) => {
    const want = segments(pattern)
    return want.length === got.length && want.every((s, i) => s.startsWith(':') ? got[i] !== '' : s === got[i])
  })
}
