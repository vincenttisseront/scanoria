// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (E, J14) : branchement de la recette sur les fonctions du chantier A
// (contrats 49 et 50). La cible éphémère est créée par createDastTarget, qui
// revérifie que l'attestant (l'administrateur qui a déclaré la politique) est
// une personne active et administratrice, puis dépose resolve-dast-target ;
// l'analyse DAST passe par enqueueScan avec la cible et le mode passif,
// autorisés dans la même transaction (authorizeDastScan). Les erreurs de A
// sont rendues dans les codes de la recette, jamais en texte libre.

import { getPool } from '../utils/db'
import { apiError } from '../utils/http'
import { createDastTarget, DastError } from '../dast/targets'
import { DAST_PROFILE } from '../dast/scans'
import { enqueueScan } from '../scans/enqueue'
import type { Requester } from '../utils/requests'
import type { RecetteDeps } from './recette'

const SYSTEM_REQUESTER: Requester = { userId: 0, username: 'system' }

export function recetteDepsFromDast(): RecetteDeps {
  return {
    async createTarget(db, input, actor) {
      try {
        // La demande au helper est celle de l'appliance (la CD n'est pas un compte de la console).
        const { target } = await createDastTarget(db, input, actor, { requester: SYSTEM_REQUESTER })
        return { target: { id: target.id } }
      }
      catch (err) {
        if (!(err instanceof DastError)) throw err
        if (err.code === 'E_FORBIDDEN') throw apiError(409, 'E_RECETTE_POLICY', { reason: 'declarer-not-admin' })
        if (err.code === 'E_VALIDATION') throw apiError(422, 'E_RECETTE_URL')
        throw apiError(409, 'E_RECETTE_STATE', { reason: err.code === 'E_EXISTS' ? 'already-reported' : 'target-refused' })
      }
    },
    async enqueueDast(input) {
      // Pool à part : la passe de déploiement garde son verrou sur sa propre connexion.
      const r = await enqueueScan(getPool(), {
        projectId: input.projectId, ref: input.ref, commit: input.commit, trigger: 'dast', profileSlug: DAST_PROFILE,
        dast: { targetId: input.targetId, mode: input.mode },
      })
      return { scanId: r.scanId }
    },
  }
}
