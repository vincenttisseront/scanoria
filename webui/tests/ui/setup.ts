// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Préparation des tests de l'application React : démontage après chaque test,
// stockage du navigateur et cookie de langue effacés, API simulée remise à zéro.

import { cleanup } from '@testing-library/react'
import { afterEach, beforeEach, vi } from 'vitest'
import { resetApi } from './helpers'

beforeEach(() => {
  localStorage.clear()
  document.cookie = 'scanoria_locale=; max-age=0; path=/'
  resetApi()
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})
