// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Migration vers React : le routeur Vue ne garde pas une page migrée, il la
// recharge pour que le serveur serve l'application React.

import { afterEach, describe, expect, it, vi } from 'vitest'
import { pageLoad } from '~/utils/page-load'
import uiSwitch from '~/plugins/ui-switch.client'
import { setUser } from './helpers'

describe('pages migrées vers React', () => {
  afterEach(() => vi.restoreAllMocks())

  it('rechargent la page au lieu d’entrer dans le routeur Vue', async () => {
    setUser('viewer')
    const assign = vi.spyOn(pageLoad, 'assign').mockImplementation(() => {})
    // Plugin appliqué à l'application de test (les plugins client n'y sont pas chargés).
    await (uiSwitch as unknown as (app: unknown) => unknown)(useNuxtApp())
    const router = useRouter()
    const before = router.currentRoute.value.fullPath
    await router.push('/help/glossary#epss')
    expect(assign).toHaveBeenCalledWith('/help/glossary#epss')
    expect(router.currentRoute.value.fullPath).toBe(before)
    assign.mockClear()
    await router.push('/scans')
    expect(assign).not.toHaveBeenCalled()
  })
})
