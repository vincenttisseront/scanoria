// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Migration vers React : une page déjà servie par l'application React
// (shared/ui-routes.ts) ne s'ouvre pas dans le routeur Vue. La navigation
// recharge la page, et le serveur sert alors l'application React.

import { isReactRoute } from '#shared/ui-routes'
import { pageLoad } from '~/utils/page-load'

export default defineNuxtPlugin(() => {
  const router = useRouter()
  router.beforeEach((to) => {
    if (!isReactRoute(to.path)) return
    pageLoad.assign(to.fullPath)
    return false
  })
})
