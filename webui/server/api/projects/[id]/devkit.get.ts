// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/projects/:id/devkit (viewer) : kit développeur du projet (F20),
// versionné avec l'appliance. Par défaut, l'installateur POSIX
// scanoria-devkit.sh ; avec ?format=json, la liste des fichiers. Aucun secret :
// ni jeton, ni valeur de secret trouvé.

import { join } from 'node:path'
import { defineEventHandler, getQuery, getRouterParam, setHeader } from 'h3'
import { getPool } from '../../../utils/db'
import { getConfig } from '../../../utils/config'
import { requireRole } from '../../../utils/http'
import { requireProject } from '../../../projects/guards'
import { getRunningVersion } from '../../../utils/appliance'
import { latestModules, readCatalogIndex } from '../../../utils/catalog'
import { consoleUrl } from '../../../forges/context'
import { CLIENT_FILE } from '../../gates/client.get'
import { MCP_BRIDGE_FILE } from '../../account/mcp-bridge.get'
import { devkitExceptions, devkitFiles, installerScript, readSmallFile } from '../../../devkit/kit'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const pool = getPool()
  const project = await requireProject(pool, getRouterParam(event, 'id'))
  const cfg = getConfig()
  const [version, index, url, exceptions, client, caPem, mcpBridge] = await Promise.all([
    getRunningVersion(cfg.versionFile),
    readCatalogIndex(cfg.catalogIndexFile),
    consoleUrl(),
    devkitExceptions(pool, project.id),
    readSmallFile(process.env.NUXT_SCANORIA_SCAN_CLIENT || CLIENT_FILE, 256 * 1024, '#!/bin/sh'),
    readSmallFile(join(cfg.publicFilesDir, 'scanoria-ca.crt'), 64 * 1024, '-----BEGIN CERTIFICATE-----'),
    readSmallFile(process.env.NUXT_SCANORIA_MCP_BRIDGE || MCP_BRIDGE_FILE, 256 * 1024, '#!/usr/bin/env node'),
  ])
  const gl = latestModules(index).get('gitleaks')
  const files = devkitFiles({
    version: version,
    project: { id: project.id, slug: project.slug },
    consoleUrl: url,
    gitleaks: gl?.image && gl.version ? { image: gl.image, version: gl.version } : null,
    client,
    mcpBridge,
    caPem,
    exceptions,
    now: new Date(),
  })
  setHeader(event, 'cache-control', 'no-store')
  setHeader(event, 'x-content-type-options', 'nosniff')
  if (getQuery(event).format === 'json') return { version: version, files }
  setHeader(event, 'content-type', 'text/x-shellscript; charset=utf-8')
  setHeader(event, 'content-disposition', 'attachment; filename="scanoria-devkit.sh"')
  return installerScript(files, version)
})
