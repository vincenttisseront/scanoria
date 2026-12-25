// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.4 (Q4) : production, développement ou hors image, sans jamais toucher à la
// gravité ni au statut ; dans le doute, aucune conclusion.

import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { coversPath, dockerIgnored, fileScope, packageScope, parseScopes, recordFindingScopes, scopeOf } from '../../server/findings/scope'
import { getFinding, listFindings } from '../../server/findings/triage'
import { sbomPage, sbomQuery } from '../../server/sbom/api'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'

const lock = (path: string, dev: string[] = [], prod: string[] = [], extra: Record<string, unknown> = {}) => ({ path, ecosystem: 'npm', opaque: false, dev, prod, ...extra })
const image = (path: string, copies: string[], extra: Record<string, unknown> = {}) => ({ path, dev: false, opaque: false, copies, dev_installs: [], dev_unknown: false, ignore: { '': [] }, ...extra })
const scopes = (locks: unknown[], images: unknown[] = []) => parseScopes(JSON.stringify({ schema: 1, locks, images }))!

describe('portée : dépendances', () => {
  it('développement seulement si aucun verrou ne la livre', () => {
    const s = scopes([lock('package-lock.json', ['vite@7.0.0', 'ms@2.0.0'], ['h3@1.0.0']), lock('api/package-lock.json', [], ['ms@2.0.0'])])
    expect(packageScope(s, 'npm', 'vite', '7.0.0')).toEqual({ scope: 'development', reason: 'lock', file: 'package-lock.json' })
    expect(packageScope(s, null, 'ms', '2.0.0')).toEqual({ scope: 'production', reason: 'lock', file: 'api/package-lock.json' })
    expect(packageScope(s, 'npm', 'h3', '1.0.0')?.scope).toBe('production')
    for (const [e, n, v] of [['npm', 'vite', '6.0.0'], ['npm', 'vite', null], ['Go', 'vite', '7.0.0']] as const) expect(packageScope(s, e, n, v)).toBeNull()
  })

  it('un verrou illisible empêche de conclure, sauf dans les tests', () => {
    const dev = lock('package-lock.json', ['vite@7.0.0'])
    expect(packageScope(scopes([dev, lock('front/yarn.lock', [], [], { opaque: true })]), 'npm', 'vite', '7.0.0')).toBeNull()
    expect(packageScope(scopes([dev, lock('tests/yarn.lock', [], [], { opaque: true })]), 'npm', 'vite', '7.0.0')?.scope).toBe('development')
  })

  it('verrou de tests, fichier de développement, noms PyPI et Packagist', () => {
    const s = scopes([lock('tests/fixtures/package-lock.json', [], ['tar@6.0.0']), lock('requirements-dev.txt', ['Foo_Bar@1.0'], [], { ecosystem: 'pypi' }), lock('composer.lock', ['acme/outil@2.0'], [], { ecosystem: 'composer' })])
    expect(packageScope(s, 'npm', 'tar', '6.0.0')?.reason).toBe('test-file')
    expect(packageScope(s, 'PyPI', 'foo.bar', '1.0')?.reason).toBe('dev-file')
    expect(packageScope(s, 'Packagist', 'Acme/outil', '2.0')?.scope).toBe('development')
  })

  it('une image qui installe les dépendances de développement les livre', () => {
    const l = [lock('package-lock.json', ['vite@7.0.0'])]
    expect(packageScope(scopes(l, [image('Dockerfile', ['.'], { dev_installs: ['npm'] })]), 'npm', 'vite', '7.0.0')).toEqual({ scope: 'production', reason: 'image-dev', file: 'Dockerfile' })
    for (const i of [image('Dockerfile.dev', ['.'], { dev: true, dev_installs: ['npm'] }), image('Dockerfile', ['.'], { dev_installs: ['pypi'] })]) expect(packageScope(scopes(l, [i]), 'npm', 'vite', '7.0.0')?.scope).toBe('development')
  })

  it('une image qui lance un script : aucune conclusion, sauf pour un verrou de tests', () => {
    const s = scopes([lock('package-lock.json', ['vite@7.0.0']), lock('tests/package-lock.json', [], ['tar@6.0.0'])], [image('Dockerfile', ['.'], { dev_unknown: true })])
    expect(packageScope(s, 'npm', 'vite', '7.0.0')).toBeNull()
    expect(packageScope(s, 'npm', 'tar', '6.0.0')?.scope).toBe('development')
  })

  it('document hostile ou d’une autre version : refusé', () => {
    for (const x of ['', '{', '[]', '{"schema":2,"locks":[],"images":[]}', '{"schema":1,"locks":[{"path":3}],"images":[]}']) expect(parseScopes(x)).toBeNull()
  })
})

describe('portée : fichiers de code', () => {
  it('motifs de COPY et de .dockerignore', () => {
    for (const [p, f, r] of [['', 'a/b.ts', true], ['src', 'src/a.ts', true], ['src', 'srcs/a.ts', false], ['*.py', 'app.py', true], ['*.py', 'x/app.py', false],
      ['**/*.py', 'x/y/app.py', true], ['**/*.py', 'app.py', true], ['a/**/z', 'a/z', true], ['a/**', 'a/b/c', true], ['s?c', 'src/a', true], ['**', 'a', true], ['a/b', 'a', false]] as const) {
      expect([p, f, coversPath(p, f)]).toEqual([p, f, r])
    }
    expect(dockerIgnored(['scripts', '!scripts/run.sh'], 'scripts/x.sh')).toBe(true)
    expect(dockerIgnored(['scripts', '!scripts/run.sh'], 'scripts/run.sh')).toBe(false)
    expect(dockerIgnored(['/docs/'], 'docs/a.md')).toBe(true)
    // Motifs hostiles : coût borné.
    const start = Date.now()
    expect(coversPath(`${'**/'.repeat(80)}${'*a'.repeat(120)}b`, `${'a/'.repeat(200)}${'a'.repeat(200)}`)).toBe(false)
    expect(Date.now() - start).toBeLessThan(1000)
  })

  it('copié, exclu, hors des images ou indéterminé', () => {
    const s = scopes([], [image('Dockerfile', ['.'], { ignore: { '': ['scripts'] } })])
    expect(fileScope(s, 'app/main.py')).toEqual({ scope: 'production', reason: 'image-copy', file: 'Dockerfile' })
    expect(fileScope(s, 'scripts/seed.py')).toEqual({ scope: 'not-shipped', reason: 'image-none', file: 'Dockerfile' })
    // Contexte de construction : dossier du Dockerfile ou un parent.
    const api = scopes([], [image('api/Dockerfile', ['src'], { ignore: { 'api': [], '': [] } })])
    expect(fileScope(api, 'api/src/a.py')?.scope).toBe('production')
    expect(fileScope(api, 'src/a.py')?.scope).toBe('production')
    expect(fileScope(api, 'api/outils/a.py')?.scope).toBe('not-shipped')
    expect(fileScope(api, 'lambda/a.py')).toBeNull()
    // Rien copié ou copie illisible : aucune conclusion.
    for (const i of [image('Dockerfile', []), image('Dockerfile', ['src'], { opaque: true }), image('Dockerfile.dev', ['src'], { dev: true })]) expect(fileScope(scopes([], [i]), 'x.py')).toBeNull()
  })

  it('catégories sans portée : secrets, images, infrastructure', () => {
    const of = scopeOf(scopes([lock('package-lock.json', ['a@1'])], [image('Dockerfile', ['src'])]))
    const row = { id: 'x', path: 'outils/x.py', package: null }
    expect(of({ ...row, category: 'sast' })?.scope).toBe('not-shipped')
    for (const category of ['secrets', 'iac', 'ci', 'container']) expect(of({ ...row, category })).toBeNull()
    expect(of({ ...row, category: 'container', package: { ecosystem: 'npm', name: 'a', version: '1' } })).toBeNull()
  })
})

describe.skipIf(!DATABASE_URL)('portée : base (PostgreSQL)', () => {
  let db: TestDatabase
  let scansDir: string
  let projectId: string
  let n = 0
  beforeAll(async () => {
    db = await createTestDatabase()
    scansDir = await mkdtemp(join(tmpdir(), 'scanoria-scope-'))
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id)
       VALUES ('app', 'Application', 'git', 'https://forge.exemple.test/app.git', 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`)).rows[0]!.id
  })
  afterAll(async () => {
    await db?.drop()
    if (scansDir) await rm(scansDir, { recursive: true, force: true })
  })

  async function scan(ref: string, body: string | null, kind = 'git') {
    const { id, job_id: job } = (await db.pool.query<{ id: string, job_id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at)
       VALUES ($1, $2, 'manual', 50, $3, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', gen_random_uuid(), now())
       RETURNING id, job_id`, [projectId, ++n, ref])).rows[0]!
    const dir = join(scansDir, 'results', job)
    await mkdir(dir, { recursive: true })
    if (body) await writeFile(join(dir, 'scopes.json'), body)
    await writeFile(join(dir, 'result.json'), JSON.stringify({
      schema: 1, id: job, scan_id: id, status: 'ok', error: null, started_at: '2026-12-25T10:00:00Z', finished_at: '2026-12-25T10:01:00Z',
      source: { kind, commit: kind === 'git' ? 'a'.repeat(40) : null, history: kind === 'git' ? 'shallow' : 'none', files: 7, bytes: 100, skipped: [] }, modules: [],
    }))
    await db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) SELECT $1, id, false FROM findings', [id])
    return id
  }
  async function finding(title: string, extra: Record<string, unknown>) {
    const row: Record<string, unknown> = { tool: 'trivy', rule_id: title, category: 'sca', severity: 'high', title, path: 'package-lock.json', package: JSON.stringify({ ecosystem: 'npm', name: title, version: '1.0.0', fixed: ['1.0.1'] }), vuln_ids: [`CVE-2026-${1000 + title.length}`], ...extra }
    const cols = Object.keys(row)
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, ${cols.join(', ')}) VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), ${cols.map((_, i) => `$${i + 2}`).join(', ')}) RETURNING id`, [projectId, ...cols.map(c => row[c])])).rows[0]!.id
  }
  const body = (dev: string[], prod: string[]) => JSON.stringify({ schema: 1, locks: [lock('package-lock.json', dev, prod)], images: [image('Dockerfile', ['src'])] })
  const record = (scanId: string) => recordFindingScopes(db.pool, { scanId, projectId, scansDir })

  it('portée posée, masquée de « À corriger », priorité, filtre ; gravité et statut inchangés', async () => {
    const outil = await finding('outil', {})
    const livre = await finding('livre', {})
    await finding('critique', { severity: 'critical' })
    await finding('malveillant', { malicious: true })
    await finding('inconnu', {})
    await finding('script', { tool: 'opengrep', category: 'sast', package: null, vuln_ids: [], path: 'outils/a.py' })
    await finding('source', { tool: 'opengrep', category: 'sast', package: null, vuln_ids: [], path: 'src/a.py' })
    const doc = body(['outil@1.0.0', 'critique@1.0.0', 'malveillant@1.0.0'], ['livre@1.0.0'])
    const id = await scan('main', doc)
    await db.pool.query(`INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version) VALUES ($1, $2, 'pkg:npm/outil@1.0.0', 'npm', 'outil', '1.0.0'), ($1, $2, 'pkg:npm/autre@1.0.0', 'npm', 'autre', '1.0.0')`, [id, projectId])
    expect(await record(id)).toBe(6)
    const f = (await getFinding(db.pool, outil))!
    expect([f.scope?.scope, f.severity, f.status, f.mask_reason]).toEqual(['development', 'high', 'new', 'dev-only'])

    const titles = async (q: Record<string, unknown>) => (await listFindings(db.pool, { limit: 50, offset: 0, ...q })).items.map(x => x.title)
    const todo = await listFindings(db.pool, { view: 'todo', limit: 50, offset: 0 })
    expect(todo.items[0]!.title).toBe('malveillant')
    expect(todo.items.map(x => x.title).sort((a, b) => a.localeCompare(b))).toEqual(['critique', 'inconnu', 'livre', 'malveillant', 'script', 'source'])
    expect(todo.masked['dev-only']).toBe(1)
    const all = await titles({ view: 'all' })
    expect(all.indexOf('livre')).toBeLessThan(all.indexOf('outil'))
    expect(all.indexOf('source')).toBeLessThan(all.indexOf('script'))
    expect((await titles({ view: 'todo', scope: 'development' })).sort((a, b) => a.localeCompare(b))).toEqual(['critique', 'malveillant', 'outil'])
    expect(await titles({ scope: 'not-shipped' })).toEqual(['script'])
    expect(await titles({ scope: 'unknown' })).toEqual(['inconnu'])
    const page = await sbomPage(db.pool, { id, project_id: projectId, coverage: null }, sbomQuery.parse({}))
    expect(page.components.map(c => [c.name, c.scope])).toEqual([['autre', null], ['outil', 'development']])

    // Une autre branche ne peut que passer en production ; la branche par défaut décide.
    await record(await scan('essai', body(['livre@1.0.0'], ['outil@1.0.0'])))
    expect((await getFinding(db.pool, livre))!.scope?.scope).toBe('production')
    expect((await getFinding(db.pool, outil))!.scope?.scope).toBe('production')
    await record(await scan('main', doc))
    expect((await getFinding(db.pool, outil))!.scope?.scope).toBe('development')
    // Archive envoyée sur un projet Git : jamais « développement ».
    await record(await scan('essai', body([], ['outil@1.0.0'])))
    await record(await scan('archive', doc, 'archive'))
    expect((await getFinding(db.pool, outil))!.scope?.scope).toBe('production')
    await record(await scan('main', doc))
    // Pas de sources : rien ne change ; sources sans relevé : plus aucune conclusion.
    await record(await scan('main', null, 'sbom'))
    expect((await getFinding(db.pool, outil))!.scope?.scope).toBe('development')
    await record(await scan('main', '{'))
    expect((await getFinding(db.pool, outil))!.scope).toBeNull()
  })
})
