// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Préparation des tests de l'application React : démontage après chaque test,
// stockage du navigateur et cookie de langue effacés, API simulée remise à zéro.

import { cleanup } from '@testing-library/react'
import { afterEach, beforeEach, vi } from 'vitest'
import { resetApi } from './helpers'

// Un navigateur ne signale pas la promesse `finished` d'une animation annulée
// (elle est marquée comme traitée par la norme) ; happy-dom, si.
const animate = Element.prototype.animate
Element.prototype.animate = function (...args) {
  const animation = animate.apply(this, args)
  animation.finished.catch(() => {})
  return animation
}

beforeEach(() => {
  localStorage.clear()
  document.cookie = 'scanoria_locale=; max-age=0; path=/'
  document.cookie = 'dashboard-sidebar-menu=; max-age=0; path=/'
  document.documentElement.removeAttribute('style')
  resetApi()
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})
