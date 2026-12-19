// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.8 contre un vrai PostgreSQL 16 : paquets obsolètes. Résultats
// scanoria-outdated créés à la finalisation d'une analyse depuis les
// dernières versions (package_latest) et les signaux des registres
// (package_signals) déjà gardés ; jamais bloquants ; corrigés quand le
// paquet est mis à jour ; aucun module inscrit (donc rien de corrigé) quand
// l'appliance ne sait rien des composants (hors ligne).

import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { evaluateGate } from '../../server/gates/evaluate'
import { finalizeScanFindings } from '../../server/findings/ingest'
import { storeLatest } from '../../server/sbom/dates'

describe.skipIf(!DATABASE_URL)('paquets obsolètes 1.3.8 (PostgreSQL réel)', () => {
  let db: TestDatabase
  let number = 0
  let projectId = ''

  async function newScan(components: { purl: string, direct: boolean | null }[]): Promise<string> {
    const id = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at, plan)
       VALUES ($1, $2, 'schedule', 10, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', gen_random_uuid(),
               now(), '{"modules": [{"id": "osv-scanner"}]}') RETURNING id`, [projectId, ++number],
    )).rows[0]!.id
    await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'osv-scanner', '1.0.0', 'ok')`, [id])
    for (const c of components) {
      const m = /^pkg:([^/]+)\/(.+)@(.+)$/.exec(c.purl)!
      await db.pool.query(
        `INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version, direct, paths) VALUES ($1, $2, $3, $4, $5, $6, $7, '{package.json}')`,
        [id, projectId, c.purl, m[1], m[2], m[3], c.direct])
    }
    return id
  }
  const done = (id: string) => db.pool.query(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [id])
  const rows = async () => (await db.pool.query(
    `SELECT rule_id, severity, status, package->>'name' AS pkg, package->>'version' AS version FROM findings
      WHERE project_id = $1 AND tool = 'scanoria-outdated' ORDER BY rule_id, pkg`, [projectId])).rows

  beforeAll(async () => {
    db = await createTestDatabase()
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('obsoletes', 'obsoletes', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`,
    )).rows[0]!.id
  })

  afterAll(async () => {
    await db?.drop()
  })

  it('demande inachevée : purl sans réponse redemandé un jour plus tard, dernière version connue gardée', async () => {
    await db.pool.query(`INSERT INTO package_latest (purl, latest_version, checked_at) VALUES ('pkg:npm/garde@1.0.0', '2.0.0', now() - interval '9 days')`)
    await storeLatest(db.pool, new Map([['pkg:npm/garde@1.0.0', null], ['pkg:npm/muet@1.0.0', null], ['pkg:npm/vu@1.0.0', { version: '1.1.0', published: null }]]), false)
    const r = (await db.pool.query(
      `SELECT purl, latest_version, answered, round(extract(epoch FROM now() - checked_at) / 86400)::int AS age
         FROM package_latest WHERE purl IN ('pkg:npm/garde@1.0.0', 'pkg:npm/muet@1.0.0', 'pkg:npm/vu@1.0.0') ORDER BY purl`)).rows
    expect(r).toEqual([
      { purl: 'pkg:npm/garde@1.0.0', latest_version: '2.0.0', answered: true, age: 6 },
      { purl: 'pkg:npm/muet@1.0.0', latest_version: null, answered: false, age: 6 },
      { purl: 'pkg:npm/vu@1.0.0', latest_version: '1.1.0', answered: true, age: 0 },
    ])
    await db.pool.query(`DELETE FROM package_latest`)
  })

  it('hors ligne (rien de connu) : aucun module inscrit, aucun résultat', async () => {
    const s = await newScan([{ purl: 'pkg:npm/express@4.18.2', direct: true }])
    await finalizeScanFindings(db.pool, s, { complete: true })
    expect(await rows()).toEqual([])
    expect((await db.pool.query(`SELECT count(*)::int AS n FROM scan_modules WHERE scan_id = $1 AND module_id = 'scanoria-outdated'`, [s])).rows[0].n).toBe(0)
    await done(s)
  })

  it('retard, version retirée, dépréciée : résultats non bloquants ; corrigés après mise à jour', async () => {
    await db.pool.query(`INSERT INTO package_latest (purl, latest_version, latest_at, checked_at) VALUES
      ('pkg:npm/express@4.18.2', '5.1.0', '2026-10-01T00:00:00Z', now()),
      ('pkg:npm/lodash@4.17.10', '4.17.21', NULL, now()),
      ('pkg:npm/chalk@5.1.0', '5.4.0', NULL, now()),
      ('pkg:npm/express@5.1.0', '5.1.0', NULL, now())`)
    await db.pool.query(`INSERT INTO package_signals (purl, signals, repo, checked_at) VALUES
      ('pkg:npm/request@2.88.2', '{"deprecated": {"message": "request has been deprecated"}}', NULL, now()),
      ('pkg:npm/left-pad@1.3.0', '{"yanked": {"reason": "unpublished"}}', NULL, now())`)
    const s = await newScan([
      { purl: 'pkg:npm/express@4.18.2', direct: true },
      { purl: 'pkg:npm/lodash@4.17.10', direct: true },
      { purl: 'pkg:npm/chalk@5.1.0', direct: true },
      { purl: 'pkg:npm/request@2.88.2', direct: false },
      { purl: 'pkg:npm/left-pad@1.3.0', direct: false },
    ])
    await finalizeScanFindings(db.pool, s, { complete: true })
    expect(await rows()).toEqual([
      { rule_id: 'scanoria/deprecated', severity: 'low', status: 'new', pkg: 'request', version: '2.88.2' },
      { rule_id: 'scanoria/outdated', severity: 'info', status: 'new', pkg: 'chalk', version: '5.1.0' },
      { rule_id: 'scanoria/outdated', severity: 'low', status: 'new', pkg: 'express', version: '4.18.2' },
      { rule_id: 'scanoria/yanked', severity: 'medium', status: 'new', pkg: 'left-pad', version: '1.3.0' },
    ])
    const m = await db.pool.query(`SELECT status, results_count FROM scan_modules WHERE scan_id = $1 AND module_id = 'scanoria-outdated'`, [s])
    expect(m.rows).toEqual([{ status: 'ok', results_count: 4 }])
    expect((await evaluateGate(db.pool, s)).verdict).toBe('passed')
    await done(s)

    // express passe en 5.1.0, chalk reste : express corrigé, chalk toujours là.
    const s2 = await newScan([
      { purl: 'pkg:npm/express@5.1.0', direct: true },
      { purl: 'pkg:npm/chalk@5.1.0', direct: true },
      { purl: 'pkg:npm/request@2.88.2', direct: false },
      { purl: 'pkg:npm/left-pad@1.3.0', direct: false },
    ])
    await finalizeScanFindings(db.pool, s2, { complete: true })
    const after = await rows()
    expect(after.find(r => r.pkg === 'express')).toMatchObject({ status: 'fixed' })
    expect(after.find(r => r.pkg === 'chalk')).toMatchObject({ status: 'new' })
    await done(s2)
  })

  it('nouvelle version pas encore regardée (ou demande inachevée) : résultats ouverts repris, jamais corrigés', async () => {
    // chalk passe en 5.2.0 avant que le registre ait répondu ; request change de version, ses signaux arrivent en retard.
    await db.pool.query(`INSERT INTO package_latest (purl, latest_version, latest_at, answered, checked_at)
                         VALUES ('pkg:npm/chalk@5.2.0', NULL, NULL, false, now() - interval '6 days')`)
    const s3 = await newScan([
      { purl: 'pkg:npm/express@5.1.0', direct: true },
      { purl: 'pkg:npm/chalk@5.2.0', direct: true },
      { purl: 'pkg:npm/request@2.88.3', direct: false },
      { purl: 'pkg:npm/left-pad@1.3.0', direct: false },
    ])
    await finalizeScanFindings(db.pool, s3, { complete: true })
    const r = await rows()
    expect(r.find(x => x.pkg === 'chalk')).toMatchObject({ rule_id: 'scanoria/outdated', status: 'new', version: '5.1.0' })
    expect(r.find(x => x.pkg === 'request')).toMatchObject({ rule_id: 'scanoria/deprecated', status: 'new' })
    expect(r.find(x => x.pkg === 'left-pad')).toMatchObject({ rule_id: 'scanoria/yanked', status: 'new' })
    await done(s3)

    // Le registre a répondu : chalk 5.2.0 reste en retard mineur ; request n'a plus de signal.
    await db.pool.query(`UPDATE package_latest SET latest_version = '5.4.0', answered = true, checked_at = now() WHERE purl = 'pkg:npm/chalk@5.2.0'`)
    await db.pool.query(`INSERT INTO package_signals (purl, signals, checked_at) VALUES ('pkg:npm/request@2.88.3', '{}', now())`)
    const s4 = await newScan([
      { purl: 'pkg:npm/express@5.1.0', direct: true },
      { purl: 'pkg:npm/chalk@5.2.0', direct: true },
      { purl: 'pkg:npm/request@2.88.3', direct: false },
    ])
    await finalizeScanFindings(db.pool, s4, { complete: true })
    const r4 = await rows()
    expect(r4.find(x => x.pkg === 'chalk')).toMatchObject({ status: 'new', version: '5.2.0' })
    expect(r4.find(x => x.pkg === 'request')).toMatchObject({ status: 'fixed' })
    expect(r4.find(x => x.pkg === 'left-pad')).toMatchObject({ status: 'fixed' })
    await done(s4)
  })
})
