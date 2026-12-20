// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Non-régression de l'OpenAPI (1.0, chantier E, contrat 59) : toute route
// servie par la console (fichiers de server/api et server/routes) est décrite
// dans GET /api/openapi.json, avec sa méthode ; le test nomme chaque route
// oubliée. Inversement, l'OpenAPI ne décrit aucune route qui n'existe pas.

import { existsSync, readdirSync } from 'node:fs'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, relative, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createApp, createRouter, toWebHandler, type EventHandler } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { loadConfig, setConfig } from '../../server/utils/config'

const SERVER_DIR = fileURLToPath(new URL('../../server', import.meta.url))
const METHODS = ['get', 'post', 'put', 'patch', 'delete'] as const

interface Route { method: string, path: string, file: string }

/** Fichiers de routes Nitro → chemins OpenAPI (« [id] » → « {id} », « index » → racine). */
function fileRoutes(base: string, prefix: string): Route[] {
  const out: Route[] = []
  if (!existsSync(base)) return out
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
        continue
      }
      const m = /^(.+)\.(get|post|put|patch|delete)\.ts$/.exec(entry.name)
      if (!m) {
        // Un fichier sans méthode répondrait à toutes : il serait invisible ici.
        out.push({ method: 'any', path: relative(base, full), file: full })
        continue
      }
      const segments = relative(base, dir).split(sep).filter(Boolean)
      if (m[1] !== 'index') segments.push(m[1]!)
      const path = `${prefix}/${segments.map(s => s.replace(/^\[(.+)\]$/, '{$1}')).join('/')}`.replace(/(.)\/$/, '$1')
      out.push({ method: m[2]!, path, file: relative(SERVER_DIR, full) })
    }
  }
  walk(base)
  return out.sort((a, b) => `${a.path} ${a.method}`.localeCompare(`${b.path} ${b.method}`))
}

// Métadonnées OAuth du point MCP (1.4.4) : servies par le middleware
// server/middleware/mcp-wellknown.ts, pas par un fichier de route.
const MIDDLEWARE_ROUTES = [
  { method: 'get', path: '/.well-known/oauth-protected-resource/mcp', file: 'server/middleware/mcp-wellknown.ts' },
  { method: 'get', path: '/.well-known/oauth-authorization-server', file: 'server/middleware/mcp-wellknown.ts' },
]
const ROUTES = [...fileRoutes(join(SERVER_DIR, 'api'), '/api'), ...fileRoutes(join(SERVER_DIR, 'routes'), ''), ...MIDDLEWARE_ROUTES]

describe('OpenAPI : toutes les routes décrites', () => {
  let root: string
  let spec: { paths: Record<string, Record<string, { 'summary'?: string, 'x-scanoria-role'?: string }>> }

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'scanoria-openapi-'))
    await writeFile(join(root, 'VERSION'), '1.0.0\n')
    setConfig(loadConfig({ NUXT_VERSION_FILE: join(root, 'VERSION'), NUXT_DATABASE_URL: 'postgresql:///unused' }))
    const app = createApp()
    const router = createRouter()
    router.get('/api/openapi.json', (await import('../../server/api/openapi.json.get')).default as EventHandler)
    app.use(router)
    const res = await toWebHandler(app)(new Request('https://analyse.exemple.test/api/openapi.json'))
    expect(res.status).toBe(200)
    spec = await res.json() as typeof spec
  })

  afterAll(async () => {
    await rm(root, { recursive: true, force: true })
  })

  it('chaque fichier de route porte sa méthode dans son nom', () => {
    expect(ROUTES.filter(r => r.method === 'any').map(r => r.path)).toEqual([])
    expect(ROUTES.length).toBeGreaterThan(100)
  })

  it('chaque route de server/api et server/routes est décrite, avec sa méthode', () => {
    const missing = ROUTES
      .filter(r => r.method !== 'any' && !spec.paths[r.path]?.[r.method])
      .map(r => `${r.method.toUpperCase()} ${r.path} (${r.file})`)
    expect(missing, `routes absentes de l'OpenAPI :\n${missing.join('\n')}`).toEqual([])
  })

  it('l\'OpenAPI ne décrit que des routes qui existent', () => {
    const served = new Set(ROUTES.map(r => `${r.method} ${r.path}`))
    const ghosts: string[] = []
    for (const [path, ops] of Object.entries(spec.paths)) {
      for (const method of Object.keys(ops)) {
        if ((METHODS as readonly string[]).includes(method) && !served.has(`${method} ${path}`)) ghosts.push(`${method.toUpperCase()} ${path}`)
      }
    }
    expect(ghosts, `routes décrites mais absentes :\n${ghosts.join('\n')}`).toEqual([])
  })

  it('chaque opération a un résumé et un rôle', () => {
    const roles = new Set(['public', 'viewer', 'operator', 'admin'])
    const bad: string[] = []
    for (const [path, ops] of Object.entries(spec.paths)) {
      for (const [method, op] of Object.entries(ops)) {
        if (!op.summary || !roles.has(op['x-scanoria-role'] ?? '')) bad.push(`${method.toUpperCase()} ${path}`)
      }
    }
    expect(bad).toEqual([])
  })
})
