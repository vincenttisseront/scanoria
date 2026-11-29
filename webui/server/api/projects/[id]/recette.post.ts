// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/projects/:id/recette (J14, contrat 54) : la CD de recette
// rapporte l'environnement qu'elle a créé pour l'analyse de release scan_id,
// {scan_id, url}, ou sa destruction, {scan_id, state: "destroyed"}. Jeton
// d'API du projet (portée scan:create), jeton OIDC de la CI (J4) ou session
// operator. Une identité non humaine peut RAPPORTER une URL, jamais déclarer
// une cible : la cible éphémère n'est créée que si l'URL correspond au modèle
// déclaré par un administrateur pour ce projet.
// → 201 {target_id, url, expires_at} ; 200 si déjà rapportée ; 422 E_RECETTE_URL
// hors modèle ; 409 E_RECETTE_STATE / E_RECETTE_POLICY.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, clientAddress, readValidated } from '../../../utils/http'
import { getProjectRef } from '../../../gates/gates'
import { ciCaller, gateError, tokenLabel, uuidParam } from '../../../gates/http'
import { createEphemeralTarget, recetteReportSchema, recetteRunFor, releaseRecette } from '../../../deploy/recette'

export default defineEventHandler(async (event) => {
  const caller = ciCaller(event, 'scan:create', 'operator')
  const projectId = uuidParam(getRouterParam(event, 'id'))
  const body = await readValidated(event, recetteReportSchema)
  const pool = getPool()
  const project = await getProjectRef(pool, projectId)
  if (!project) throw apiError(404, 'E_NOT_FOUND')
  if (project.archived) throw gateError(409, 'E_PROJECT_ARCHIVED')
  // Cloisonnement : l'analyse et sa recette appartiennent au projet de l'URL (et du jeton).
  const run = await recetteRunFor(pool, projectId, body.scan_id.toLowerCase())
  if (!run) throw apiError(404, 'E_NOT_FOUND')
  const actor = caller.kind === 'user'
    ? { type: 'user' as const, userId: caller.auth.user.id, username: caller.auth.user.username, ip: clientAddress(event) }
    : { type: 'system' as const, username: tokenLabel(caller.token), ip: clientAddress(event) }
  if ('state' in body) {
    return { expired: await releaseRecette(pool, run.deployment_id, actor) }
  }
  const out = await createEphemeralTarget(pool, run.deployment_id, { url: body.url }, actor)
  setResponseStatus(event, out.created ? 201 : 200)
  return { target_id: out.target_id, url: out.url, expires_at: out.expires_at }
})
