// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/catalog/sdk (operator) : SDK de scanner (F15) de la version
// installée, en un installateur POSIX (scanoria-sdk.sh) ; ?format=json liste
// les fichiers. Avec une copie de l'index officiel installé
// (official-index.json) pour vérifier dépendances et identifiants réservés.

import { defineEventHandler, getQuery, setHeader } from 'h3'
import { getConfig } from '../../utils/config'
import { apiError, requireRole } from '../../utils/http'
import { getRunningVersion } from '../../utils/appliance'
import { SDK_DIR_DEFAULT, sdkFiles, sdkInstaller, type SdkFile } from '../../catalog-private/sdk'
import { readSmallFile } from '../../devkit/kit'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  const cfg = getConfig()
  const [version, files, official] = await Promise.all([
    getRunningVersion(cfg.versionFile),
    sdkFiles(process.env.NUXT_SDK_DIR || SDK_DIR_DEFAULT).catch((): SdkFile[] => []),
    readSmallFile(cfg.catalogIndexFile, 8 * 1024 * 1024, '{'),
  ])
  if (!files.some(f => f.path === 'scanoria-sdk')) throw apiError(503, 'E_UNAVAILABLE')
  if (official) files.push({ path: 'official-index.json', content: official, executable: false })
  setHeader(event, 'cache-control', 'no-store')
  setHeader(event, 'x-content-type-options', 'nosniff')
  if (getQuery(event).format === 'json') return { version, files: files.map(f => ({ path: f.path, executable: f.executable, bytes: Buffer.byteLength(f.content) })) }
  setHeader(event, 'content-type', 'text/x-shellscript; charset=utf-8')
  setHeader(event, 'content-disposition', 'attachment; filename="scanoria-sdk.sh"')
  return sdkInstaller(files, version ?? 'dev')
})
