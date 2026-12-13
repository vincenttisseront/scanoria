// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Pages migrées vers React : servies par l'application React (utils/ui-switch.ts).
// La page est embarquée comme ressource du serveur (serverAssets « ui »).

import { createUiSwitch } from '../utils/ui-switch'

export default createUiSwitch(async () => {
  const raw = await useStorage('assets:ui').getItemRaw('index.html')
  if (raw === null || raw === undefined) return null
  return typeof raw === 'string' ? raw : Buffer.from(raw as Uint8Array).toString('utf8')
}, { cache: !import.meta.dev })
