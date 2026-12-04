// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins d'introduction d'un composant vulnérable contre un vrai
// PostgreSQL 16 : liens rangés à l'ingestion du SBOM (migration 028),
// remplacés au rejeu, chemins les plus courts depuis une dépendance directe,
// et repli sans graphe.

import { randomBytes } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createTestDatabase, DATABASE_URL, type TestDatabase } from '../helpers/db'
import { ingestSbom } from '../../server/sbom/ingest'
import { findingPaths } from '../../server/sbom/paths'

const DOC = {
  bomFormat: 'CycloneDX', specVersion: '1.6',
  metadata: { component: { 'bom-ref': 'app', 'name': 'demo' } },
  components: [
    { 'bom-ref': 'e', 'name': 'express', 'purl': 'pkg:npm/express@4.21.2' },
    { 'bom-ref': 'b', 'name': 'body-parser', 'purl': 'pkg:npm/body-parser@1.20.3' },
    { 'bom-ref': 'q', 'name': 'qs', 'purl': 'pkg:npm/qs@6.13.0' },
    { 'bom-ref': 't', 'name': 'typing_extensions', 'purl': 'pkg:pypi/typing-extensions@4.12.2' },
  ],
  dependencies: [
    { ref: 'app', dependsOn: ['e', 't'] },
    { ref: 'e', dependsOn: ['b', 'q'] },
    { ref: 'b', dependsOn: ['q'] },
  ],
}

describe.skipIf(!DATABASE_URL)('chemins d’introduction (PostgreSQL réel)', () => {
  let db: TestDatabase
  let projectId: string
  let n = 0

  async function scan(): Promise<string> {
    n++
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, started_at, finished_at)
       VALUES ($1, $2::int, 'manual', 50, 'main', $3, (SELECT id FROM profiles WHERE slug = 'complet'), (SELECT id FROM gates WHERE slug = 'defaut'),
               'done', now(), now() + make_interval(secs => $2::int)) RETURNING id`, [projectId, n, 'a'.repeat(40)])).rows[0]!.id
  }
  async function finding(pkg: Record<string, unknown> | null, lastScan: string | null = null): Promise<string> {
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, vuln_ids, package, last_scan_id)
       VALUES ($1, $2, 'osv-scanner', 'GHSA-xxxx', 'sca', 'high', 'qs prototype pollution', '{CVE-2026-0001}', $3, $4) RETURNING id`,
      [projectId, randomBytes(32).toString('hex'), pkg ? JSON.stringify(pkg) : null, lastScan])).rows[0]!.id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id)
       VALUES ('demo', 'Démo', 'git', 'https://forge.exemple.test/demo.git', (SELECT id FROM profiles WHERE slug = 'complet'),
               (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`)).rows[0]!.id
  })
  afterAll(async () => {
    await db?.drop()
  })

  it('rend l’absence de paquet, puis de SBOM', async () => {
    expect((await findingPaths(db.pool, await finding(null)))?.state).toBe('no-package')
    expect((await findingPaths(db.pool, await finding({ ecosystem: 'npm', name: 'qs', version: '6.13.0' })))?.state).toBe('no-sbom')
    expect(await findingPaths(db.pool, '00000000-0000-0000-0000-000000000000')).toBeNull()
  })

  it('range les liens à l’ingestion et donne les chemins les plus courts', async () => {
    const s = await scan()
    const cov = await ingestSbom(db.pool, { scanId: s, projectId, doc: DOC, moduleId: 'syft' })
    expect(cov).toMatchObject({ edges: 3 })
    const f = await finding({ ecosystem: 'npm', name: 'qs', version: '6.13.0' }, s)
    const r = await findingPaths(db.pool, f)
    expect(r).toMatchObject({ state: 'ok', scan: { id: s }, total_paths: 2, truncated: false })
    expect(r!.paths).toEqual([
      ['pkg:npm/express@4.21.2', 'pkg:npm/qs@6.13.0'],
      ['pkg:npm/express@4.21.2', 'pkg:npm/body-parser@1.20.3', 'pkg:npm/qs@6.13.0'],
    ])
    expect(r!.nodes.find(x => x.target)).toMatchObject({ name: 'qs', version: '6.13.0', direct: false })
    expect(r!.nodes.find(x => x.name === 'express')).toMatchObject({ direct: true, target: false })
    // PyPI : nom normalisé (PEP 503), dépendance directe.
    const py = await findingPaths(db.pool, await finding({ ecosystem: 'PyPI', name: 'Typing.Extensions', version: '4.12.2' }, s))
    expect(py).toMatchObject({ state: 'ok', paths: [['pkg:pypi/typing-extensions@4.12.2']] })
    // Autre version que celle du SBOM : composant de même nom, signalé.
    const other = await findingPaths(db.pool, await finding({ ecosystem: 'npm', name: 'qs', version: '1.0.0' }, s))
    expect(other).toMatchObject({ state: 'ok', version_mismatch: true, targets: [{ version: '6.13.0' }] })
    // Nom inconnu : absent ; un « % » ne joue pas le rôle d'un joker.
    expect((await findingPaths(db.pool, await finding({ ecosystem: 'npm', name: 'q%', version: '6.13.0' }, s)))?.state).toBe('not-in-sbom')
    // Rejeu sans graphe : liens remplacés, repli sur le seul caractère direct.
    await ingestSbom(db.pool, { scanId: s, projectId, doc: { ...DOC, dependencies: [{ ref: 'app', dependsOn: ['e'] }] }, moduleId: 'syft' })
    expect((await db.pool.query('SELECT 1 FROM sbom_edges WHERE scan_id = $1', [s])).rowCount).toBe(0)
    const fallback = await findingPaths(db.pool, f)
    expect(fallback).toMatchObject({ state: 'no-graph', paths: [], targets: [{ name: 'qs', direct: false }] })
  })

  it('signale un composant transitif dont le parent manque au graphe', async () => {
    const s = await scan()
    await ingestSbom(db.pool, { scanId: s, projectId, doc: { ...DOC, dependencies: [{ ref: 'app', dependsOn: ['e'] }, { ref: 'e', dependsOn: ['b'] }] }, moduleId: 'syft' })
    const r = await findingPaths(db.pool, await finding({ ecosystem: 'npm', name: 'qs', version: '6.13.0' }, s))
    expect(r).toMatchObject({ state: 'ok', paths: [['pkg:npm/qs@6.13.0']], unknown_parent: ['pkg:npm/qs@6.13.0'], version_mismatch: false })
    // Rejeu : la marque de troncature d'une ingestion précédente ne survit pas.
    await db.pool.query(`UPDATE scans SET coverage = jsonb_set(coverage, '{sbom,edges_truncated}', 'true') WHERE id = $1`, [s])
    await ingestSbom(db.pool, { scanId: s, projectId, doc: DOC, moduleId: 'syft' })
    const cov = (await db.pool.query<{ c: { sbom: Record<string, unknown> } }>('SELECT coverage AS c FROM scans WHERE id = $1', [s])).rows[0]!.c
    expect(cov.sbom).not.toHaveProperty('edges_truncated')
  })
})
