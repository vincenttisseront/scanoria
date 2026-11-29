// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/projects/:id/devkit (0.9, chantier D, F20) contre PostgreSQL :
// lecture pour tout rôle, exceptions approuvées et non expirées seulement,
// image gitleaks du catalogue, installateur ou liste JSON, aucun secret.

import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { fakeToken } from '../helpers/fake-forge'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { setConsoleUrl } from '../../server/forges/context'
import type { Role } from '#shared/schemas'
import devkitGet from '../../server/api/projects/[id]/devkit.get'

const IMAGE = `ghcr.io/gitleaks/gitleaks@sha256:${'d'.repeat(64)}`

describe.skipIf(!DATABASE_URL)('kit développeur (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let server: Server
  let base: string
  let project: string
  const users: Record<Role, number> = { viewer: 0, operator: 0, admin: 0 }
  const token = fakeToken()

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-devkit-api-'))
    await mkdir(join(root, 'public'))
    await writeFile(join(root, 'VERSION'), '0.9.0\n')
    await writeFile(join(root, 'client.sh'), '#!/bin/sh\necho client\n')
    await writeFile(join(root, 'public/scanoria-ca.crt'), '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n')
    await writeFile(join(root, 'index.json'), JSON.stringify({
      schema: 1, version: 25, generated_at: '2026-11-29T08:00:00Z', packs: [],
      modules: [{ id: 'gitleaks', name: 'gitleaks', type: 'scanner', version: '8.30.1', image: IMAGE, license: { spdx: 'MIT', restrictions: 'none' } }],
    }))
    process.env.NUXT_SCANORIA_SCAN_CLIENT = join(root, 'client.sh')
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_VERSION_FILE: join(root, 'VERSION'), NUXT_PUBLIC_FILES_DIR: join(root, 'public'),
      NUXT_CATALOG_INDEX_FILE: join(root, 'index.json'), NUXT_MODULES_STATE_FILE: join(root, 'absent.json'),
    }))
    setConsoleUrl('https://analyse.exemple.test')
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    project = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('kit', 'Kit', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`)).rows[0]!.id
    const ins = (kind: string, target: unknown, expires: string, revoked = false) => db.pool.query(
      `INSERT INTO exceptions (project_id, kind, target, reason, expires_on, revoked_at) VALUES ($1, $2, $3, 'motif de test', $4::date, $5)`,
      [project, kind, JSON.stringify(target), expires, revoked ? new Date() : null])
    await ins('path', { glob: 'fixtures/**' }, '2099-01-01')
    await ins('path', { glob: 'expire/**' }, '2020-01-01')
    await ins('path', { glob: 'revoque/**' }, '2099-01-01', true)
    await ins('rule', { rule_id: 'generic-api-key', tool: 'gitleaks' }, '2099-01-01')
    await ins('vuln', { id: 'CVE-2026-0001' }, '2099-01-01')
    // Demande en attente et exception refusée (F5, J15) : jamais dans le kit.
    await db.pool.query(
      `INSERT INTO exceptions (project_id, kind, target, reason, expires_on, status, decided_at) VALUES
         ($1, 'path', '{"glob": "zz-demande/**"}', 'motif de test', '2099-01-01', 'requested', NULL),
         ($1, 'path', '{"glob": "zz-refusee/**"}', 'motif de test', '2099-01-01', 'refused', now())`, [project])
    // Un jeton d'API du projet existe : il n'entre jamais dans le kit.
    await db.pool.query(`INSERT INTO api_tokens (project_id, name, token_hash, prefix) VALUES ($1, 'ci', $2, $3)`, [project, 'e'.repeat(64), token.slice(0, 8)])

    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | undefined
      if (role) event.context.auth = { user: { id: users[role], username: role, displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/projects/:id/devkit', devkitGet)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    setConsoleUrl()
    delete process.env.NUXT_SCANORIA_SCAN_CLIENT
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('anonyme refusé, projet inconnu 404', async () => {
    expect((await fetch(`${base}/api/projects/${project}/devkit`)).status).toBe(401)
    expect((await fetch(`${base}/api/projects/00000000-0000-4000-8000-000000000000/devkit`, { headers: { 'x-test-role': 'viewer' } })).status).toBe(404)
    expect((await fetch(`${base}/api/projects/x/devkit`, { headers: { 'x-test-role': 'viewer' } })).status).toBe(404)
  })

  it('liste JSON : exceptions en vigueur, image du catalogue, version de l’appliance, aucun secret', async () => {
    const res = await fetch(`${base}/api/projects/${project}/devkit?format=json`, { headers: { 'x-test-role': 'viewer' } })
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
    const body = await res.json() as { version: string, files: { path: string, content: string }[] }
    expect(body.version).toBe('0.9.0')
    const file = (p: string) => body.files.find(f => f.path === p)!.content
    expect(file('.scanoria/gitleaks.toml')).toContain('^fixtures/.*$')
    expect(file('.scanoria/gitleaks.toml')).toContain('disabledRules = ["generic-api-key"]')
    expect(file('.scanoria/gitleaks.toml')).not.toMatch(/expire|revoque|zz-demande|zz-refusee|CVE/)
    expect(file('.scanoria/hooks/pre-commit')).toContain(`IMAGE="${IMAGE}"`)
    expect(file('.scanoria/scanoria.env')).toContain('SCANORIA_URL=https://analyse.exemple.test')
    expect(file('.scanoria/bin/scanoria-scan')).toBe('#!/bin/sh\necho client\n')
    expect(body.files.map(f => f.path)).toContain('.scanoria/scanoria-ca.crt')
    expect(JSON.stringify(body)).not.toContain(token.slice(0, 8))
  })

  it('installateur téléchargeable', async () => {
    const res = await fetch(`${base}/api/projects/${project}/devkit`, { headers: { 'x-test-role': 'viewer' } })
    expect(res.status).toBe(200)
    expect(res.headers.get('content-type')).toContain('text/x-shellscript')
    expect(res.headers.get('content-disposition')).toBe('attachment; filename="scanoria-devkit.sh"')
    const text = await res.text()
    expect(text.startsWith('#!/bin/sh\n')).toBe(true)
    expect(text).toContain('cat > \'.scanoria/gitleaks.toml\' <<\'SCANORIA_EOF_')
  })
})
