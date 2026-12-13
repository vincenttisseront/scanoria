// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Liens de l'application React pendant la migration : une page déjà migrée
// (shared/ui-routes.ts) s'ouvre par le routeur React, sans rechargement ; une
// page encore en Vue, ou une adresse externe, par un lien ordinaire.
// Branché sur tous les composants Astryx par LinkProvider (main.tsx).

import { forwardRef, type AnchorHTMLAttributes } from 'react'
import { Link as RouterLink } from 'react-router'
import { isReactRoute } from '#shared/ui-routes'

let navigate: ((to: string) => void) | null = null

/** Chargement complet d'une page (remplacé dans les tests). */
export const browser = {
  assign: (href: string) => window.location.assign(href),
  replace: (href: string) => window.location.replace(href),
}

/** Le routeur React enregistre ici sa fonction de navigation (App.tsx). */
export function registerNavigate(fn: ((to: string) => void) | null): void {
  navigate = fn
}

function isInternal(href: string): boolean {
  return href.startsWith('/') && !href.startsWith('//') && !href.startsWith('/\\')
}

/** Navigation programmée : routeur React si la page est migrée, sinon rechargement. */
export function goTo(href: string): void {
  if (navigate && isInternal(href) && isReactRoute(href)) navigate(href)
  else browser.assign(href)
}

type Props = AnchorHTMLAttributes<HTMLAnchorElement> & { href?: string }

export const ConsoleLink = forwardRef<HTMLAnchorElement, Props>(function ConsoleLink({ href, ...rest }, ref) {
  if (href && isInternal(href) && isReactRoute(href) && !rest.target && !rest.download) {
    return <RouterLink ref={ref} to={href} {...rest} />
  }
  return <a ref={ref} href={href} {...rest} />
})
