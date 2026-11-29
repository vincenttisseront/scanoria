// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (E, J14) : la recette éphémère utilise les cibles et analyses DAST du
// chantier A. Sans ce branchement, une recette est défavorable
// (« dast-unavailable »), jamais favorable par défaut (G13).

import { setRecetteDeps } from '../deploy/recette'
import { recetteDepsFromDast } from '../deploy/recette-deps'

export default defineNitroPlugin(() => {
  setRecetteDeps(recetteDepsFromDast())
})
