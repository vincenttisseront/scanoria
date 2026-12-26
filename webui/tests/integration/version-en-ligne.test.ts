// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Version en ligne comparée aux releases (1.6.18, T9) contre un vrai PostgreSQL
// 16 : fichiers publics d'une release gardés, demande au module, jugement refait
// à la lecture, message seulement quand la situation change, réglage audité.

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { recordPublicFiles, versionNews, versionToCheck } from '../../server/online/version'
import type { VersionVerdict } from '../../shared/online-version'

const blob = (c: string) => c.repeat(40)
const commit = (n: number) => String(n).padStart(40, '0')
const sarif = (files: unknown) => ({ runs: [{ properties: { 'scanoria/public': { files } } }] })

describe.skipIf(!DATABASE_URL)('version en ligne (PostgreSQL)', () => {
  let h: Harness
  let viewer: Client
  let operator: Client
  let project: string
  let target: string
  let number = 0
  const q = (sql: string, p: unknown[] = []) => h.db.pool.query(sql, p)
  const detail = async () => (await h.call(`/api/applications/${target}`, { client: viewer })).data as { version: VersionVerdict | null, version_source: unknown }

  async function scan(trigger: string, verdict: string, extra: { commit?: string, target?: string } = {}): Promise<string> {
    number++
    return (await q(`INSERT INTO scans (project_id, number, ref, commit_sha, trigger, profile_id, gate_id, priority, status, verdict, finished_at, queued_at, dast_target_id, dast_mode)
      SELECT p.id, $2::int, 'trunk', $3, $4, p.profile_id, p.gate_id, 10, 'done', $5, now(), now() + make_interval(secs => $2::int), $6::uuid, CASE WHEN $6::uuid IS NULL THEN NULL ELSE 'passive' END
        FROM projects p WHERE p.id = $1 RETURNING id::text`, [project, number, extra.commit ?? commit(999), trigger, verdict, extra.target ?? null])).rows[0].id as string
  }
  async function release(tag: string, n: number, verdict: string | null, files?: [string, string][]) {
    const id = verdict ? await scan('release', verdict, { commit: commit(n) }) : null
    await q(`INSERT INTO release_candidates (project_id, tag, commit_sha, source, scan_id) VALUES ($1, $2, $3, 'pull', $4)`, [project, tag, commit(n), id])
    if (files) await recordPublicFiles(h.db.pool, project, commit(n), sarif(files))
  }
  async function test(announced: string[], files: Record<string, string> = {}): Promise<string> {
    const id = await scan('dast', 'passed', { target })
    await q(`INSERT INTO dast_facts (scan_id, module_id, kind, data) VALUES ($1, 'online-check', 'version', $2)`, [id, JSON.stringify({
      announced: announced.map(value => ({ kind: 'version', value, from: 'address', where: '/version' })), files: Object.entries(files).map(([url, b]) => ({ url, blob: b })), asked: 2, complete: true })])
    return id
  }

  beforeAll(async () => {
    h = await startHarness('version')
    viewer = await h.login('ver-viewer', 'viewer')
    operator = await h.login('ver-operator', 'operator')
    project = (await q(`INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id, default_branch) VALUES ('portail', 'Portail', 'git', 'https://forge.exemple.test/a/portail.git',
      (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'trunk') RETURNING id::text`)).rows[0].id as string
  }, 60_000)
  beforeEach(async () => {
    for (const t of ['release_candidates', 'release_public_files', 'scans', 'dast_targets']) await q(`DELETE FROM ${t}`)
    target = (await q(`INSERT INTO dast_targets (name, url, owner, attestation, attested_by, project_id, addresses, state)
      VALUES ('portail', 'https://portail.exemple.test/', 'Équipe', 'Autorisé par le propriétaire.', (SELECT min(id) FROM users), $1, '{192.0.2.10}'::inet[], 'active') RETURNING id::text`, [project])).rows[0].id as string
  })
  afterAll(() => h?.close())

  it('jugement refait à la lecture : une release acceptée après le test met l\'application en retard', async () => {
    expect((await detail()).version).toBeNull()
    await release('v1.9.0', 1, 'passed')
    await test(['1.9.0'])
    expect((await detail()).version).toMatchObject({ state: 'announced', release: { tag: 'v1.9.0', status: 'accepted' }, scan_number: expect.any(Number) })
    // v1.10.0 suit v1.9.0 : ordre des versions, pas des lettres.
    await release('v1.10.0', 2, 'passed')
    expect((await detail()).version).toMatchObject({ state: 'older', behind: 1, latest: { tag: 'v1.10.0' } })
    await release('v2.0.0', 3, 'failed')
    await release('v2.1.0', 4, null)
    await test(['2.0.0'])
    expect((await detail()).version).toMatchObject({ state: 'refused', latest: { tag: 'v1.10.0' } })
    await test(['2.1.0'])
    expect((await detail()).version).toMatchObject({ state: 'unscanned' })
  })

  it('fichiers publics : ceux qui distinguent les releases d\'abord ; entrées mal formées écartées', async () => {
    await release('v1', 1, 'passed', [['public/a.txt', blob('a')], ['public/z.css', blob('1')]])
    await release('v2', 2, 'passed', [['public/a.txt', blob('a')], ['public/z.css', blob('2')], ['src/x.js', blob('3')]])
    await recordPublicFiles(h.db.pool, project, commit(3), sarif([['../x', 'court'], ['public/o k.css', blob('a')], 5]))
    await recordPublicFiles(h.db.pool, project, commit(4), { runs: [{}] })
    expect((await q('SELECT commit_sha, files FROM release_public_files WHERE commit_sha IN ($1, $2)', [commit(3), commit(4)])).rows).toEqual([{ commit_sha: commit(3), files: [] }])
    expect(await versionToCheck(h.db.pool, project, target)).toEqual({ files: [['/z.css'], ['/a.txt']] })
    await test([], { '/a.txt': blob('a'), '/z.css': blob('2') })
    expect((await detail()).version).toMatchObject({ state: 'validated', by: 'files', release: { tag: 'v2' }, compared: 2 })
  })

  it('message : au premier test pour une version refusée, ensuite seulement quand la situation change', async () => {
    await release('v1.0.0', 1, 'passed')
    await release('v2.0.0', 2, 'passed')
    await release('v3.0.0', 3, 'inconclusive')
    const news = async (announced: string[]) => versionNews(h.db.pool, target, project, await test(announced))
    expect(await news(['3.0.0'])).toEqual({ state: 'refused', tag: 'v3.0.0' })
    expect(await news(['3.0.0'])).toBeNull()
    expect(await news(['2.0.0'])).toBeNull()
    expect(await news(['1.0.0'])).toEqual({ state: 'older', tag: 'v1.0.0' })
    expect(await news(['1.0.0'])).toBeNull()
    expect(await news([])).toBeNull()
  })

  it('source déclarée : opérateur seulement, chemin de l\'application seulement, auditée, transmise au module', async () => {
    const put = (source: unknown, client = operator) => h.call(`/api/applications/${target}/version-source`, { method: 'PUT', json: { source }, client })
    expect((await put({ path: '/api/about', key: null }, viewer)).status).toBe(403)
    for (const path of ['//autre.exemple.test/x', 'https://autre.exemple.test/', '/x?y=1', '/x y', '/', '/a/../b']) expect((await put({ path, key: null })).status, path).toBe(400)
    expect((await put({ path: '/api/about', key: '..' })).status).toBe(400)
    expect(await put({ path: '/api/about', key: 'build.version' })).toMatchObject({ status: 200 })
    expect((await detail()).version_source).toEqual({ path: '/api/about', key: 'build.version' })
    expect(await versionToCheck(h.db.pool, project, target)).toEqual({ files: [], source: { path: '/api/about', key: 'build.version' } })
    expect((await put(null)).status).toBe(200)
    expect((await detail()).version_source).toBeNull()
    expect((await q(`SELECT count(*)::int AS n FROM audit_log WHERE action = 'dast.version-source.update'`)).rows[0].n).toBe(2)
  })
})
