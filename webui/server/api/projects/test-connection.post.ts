// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/projects/test-connection (operator) : test d'accès à un dépôt Git
// en HTTPS avant son ajout (assistant, 1.1). Une requête « smart HTTP » ;
// rien n'est cloné, rien n'est enregistré, le jeton n'est jamais renvoyé.
// Un dépôt SSH se vérifie par le relevé de ses clés d'hôte (ssh-hostkeys).

import { defineEventHandler } from 'h3'
import { readValidated, requireRole } from '../../utils/http'
import { mapProjectError, projectError } from '../../projects/errors'
import { parseGitUrl } from '../../projects/git-url'
import { probeHttpsRepo } from '../../projects/git-probe'
import { testConnectionSchema } from '../../projects/schemas'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  const body = await readValidated(event, testConnectionSchema)
  try {
    const url = parseGitUrl(body.url)
    if (url.kind !== 'https') throw projectError(400, 'E_GIT_URL')
    const probe = await probeHttpsRepo(url.url, { token: body.token, username: body.username })
    return { ok: true, ...probe }
  }
  catch (err) {
    mapProjectError(err)
  }
})
