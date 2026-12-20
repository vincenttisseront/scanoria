// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.5 (K5 sur notre propre serveur) : ce que le serveur MCP de l'appliance
// annonce à Claude (réponse à initialize et liste complète des outils, en
// français et en anglais) est enregistré dans tests/mcp-self/. Le job CI
// ia-modules-live (b36-live) passe cet enregistrement dans Cisco MCP Scanner
// (règles YARA, image du module, confinée comme sur l'appliance) et exige
// zéro constat. Ce test garantit que l'enregistrement est exactement la
// réponse du serveur : un outil ajouté ou une description changée sans
// mettre l'enregistrement à jour fait échouer la CI.
// Mise à jour : SCANORIA_UPDATE_MCP_SELF=1 npx vitest run tests/unit/mcp-self-snapshot.test.ts

import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type pg from 'pg'
import { describe, expect, it } from 'vitest'
import { handleMessage } from '../../server/mcp/protocol'
import { MCP_SCOPES, type McpCaller } from '../../server/mcp/tokens'
import { TOOLS } from '../../server/mcp/tools'

const DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'mcp-self')
// Ni initialize ni tools/list ne touchent la base.
const noDb = new Proxy({}, {
  get: () => {
    throw new Error('base de données inattendue')
  },
}) as unknown as pg.Pool

async function announced(locale: 'fr' | 'en') {
  // Appelant le plus large possible : toutes les portées, rôle operator (plafond MCP).
  const caller: McpCaller = {
    tokenId: '00000000-0000-0000-0000-000000000000', prefix: 'scp_test', userId: 1, username: 'enregistrement',
    role: 'operator', locale, scopes: [...MCP_SCOPES], projectIds: null,
  }
  const init = await handleMessage(noDb, caller, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'enregistrement', version: '0' } } }, '0.0.0')
  const list = await handleMessage(noDb, caller, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, '0.0.0')
  const i = (init.response as { result: { serverInfo: { name: string, title: string }, instructions: string } }).result
  const t = (list.response as { result: { tools: unknown[] } }).result
  // Réponses initialize et tools/list réunies, sans la version (elle change à chaque publication).
  return {
    serverInfo: { name: i.serverInfo.name, title: i.serverInfo.title },
    instructions: i.instructions,
    tools: t.tools,
  }
}

describe('serveur MCP : enregistrement analysé par Cisco MCP Scanner (1.4.5)', () => {
  for (const locale of ['fr', 'en'] as const) {
    it(`l'enregistrement ${locale} est la réponse exacte du serveur`, async () => {
      const doc = await announced(locale)
      expect(doc.tools).toHaveLength(TOOLS.length)
      const text = JSON.stringify(doc, null, 2) + '\n'
      const file = join(DIR, `mcp-server.${locale}.json`)
      if (process.env.SCANORIA_UPDATE_MCP_SELF === '1') writeFileSync(file, text)
      expect(readFileSync(file, 'utf8'), `${file} périmé : relancer avec SCANORIA_UPDATE_MCP_SELF=1`).toBe(text)
    })
  }
})
