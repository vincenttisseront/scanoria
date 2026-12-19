// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.0 (W1, W8, W15, docs/VEILLE.md) contre un vrai PostgreSQL 16 : import des
// exports osv-db et eol du helper (contrat 17), idempotent ; export sans ligne
// méta refusé ; feed désinstallé ; purls d'endoflife.date ramenés à leur base ;
// avis retiré écarté du quality gate (raison informative), sauf résultat déjà
// trié ; historique de l'avis d'un résultat ; re-corrélation ciblée des seuls
// projets touchés ; résultats de fin de vie (scanoria-eol) créés à la
// finalisation, corrigés quand le composant change de cycle, absents sans base.

import { mkdtemp, rm, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { syncVeille } from '../../server/intel/veille'
import { evaluateGate } from '../../server/gates/evaluate'
import { findingAdvisories } from '../../server/findings/advisories'
import { finalizeScanFindings } from '../../server/findings/ingest'
import { runTargetedRecorrelation } from '../../server/scans/targeted'

const gz = (rows: unknown[]) => gzipSync(rows.map(r => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n')
const day = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10)

describe.skipIf(!DATABASE_URL)('veille vulnérabilités 1.3.0 (PostgreSQL réel)', () => {
  let db: TestDatabase
  let dir: string
  let stateFile: string
  let catalogFile: string
  const project: Record<string, string> = {}
  const scan: Record<string, string> = {}
  let tick = 0
  let number = 0

  async function state(feeds: string[], modules: string[] = []) {
    // Base fraîche par rapport à l'horloge réelle : le gate applique G16 (âge des bases).
    const fresh = new Date(Date.now() - 3_600_000).toISOString()
    await writeFile(stateFile, JSON.stringify({
      modules: modules.map(id => ({ id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {}, testbed: null, route: null, last_error: null })),
      operations: [],
      feeds: feeds.map(id => ({ id, updated_at: fresh, checked_at: fresh, size_mb: 1, status: 'ok', error: null })),
    }))
  }
  async function exportFile(feed: string, rows: unknown[]) {
    const file = join(dir, `${feed}.jsonl.gz`)
    await writeFile(file, gz(rows))
    tick += 10
    const t = new Date(Date.UTC(2026, 11, 12, 6, 0, tick))
    await utimes(file, t, t)
  }
  const sync = () => syncVeille(db.pool, { modulesStateFile: stateFile, exportDir: dir, now: new Date('2026-12-12T07:00:00Z') })
  const meta = { kind: 'meta', generated_at: '2026-12-12T06:00:00Z', baseline: false, truncated: false, window_days: 7 }
  const change = (id: string, eco: string, ch: string, extra: Record<string, unknown> = {}) => ({
    kind: 'change', seen: '2026-12-12T06:00:00Z', eco, id, change: ch, modified: '2026-12-12T05:00:00Z', withdrawn: null, aliases: [], packages: [], ...extra,
  })

  async function newProject(slug: string): Promise<string> {
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`, [slug],
    )).rows[0]!.id
  }
  async function newScan(projectId: string, status: string, components: { purl: string, ecosystem: string, name: string, version: string }[] = []): Promise<string> {
    const id = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at, finished_at, plan)
       VALUES ($1, $2, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $3, gen_random_uuid(),
               now(), CASE WHEN $3 = 'done' THEN now() END, '{"modules": [{"id": "osv-scanner"}]}') RETURNING id`, [projectId, ++number, status],
    )).rows[0]!.id
    await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'osv-scanner', '1.0.0', 'ok')`, [id])
    for (const c of components) {
      await db.pool.query(
        `INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version, paths) VALUES ($1, $2, $3, $4, $5, $6, '{package-lock.json}')`,
        [id, projectId, c.purl, c.ecosystem, c.name, c.version])
    }
    return id
  }
  async function finding(projectId: string, scanId: string, values: Record<string, unknown>): Promise<string> {
    const row: Record<string, unknown> = { tool: 'osv-scanner', rule_id: 'r', category: 'sca', severity: 'critical', title: 't', ...values }
    const cols = Object.keys(row)
    const r = await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, last_scan_id, ${cols.join(', ')})
       VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), $2, ${cols.map((_, i) => `$${i + 3}`).join(', ')}) RETURNING id`,
      [projectId, scanId, ...cols.map(c => row[c])])
    await db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scanId, r.rows[0]!.id])
    return r.rows[0]!.id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    dir = await mkdtemp(join(tmpdir(), 'scanoria-veille-'))
    stateFile = join(dir, 'state.json')
    catalogFile = join(dir, 'catalog-index.json')
    await writeFile(catalogFile, JSON.stringify({
      version: 1, modules: [{
        id: 'osv-scanner', version: '1.0.0', type: 'scanner', categories: ['sca'], image: `ghcr.io/exemple/osv@sha256:${'a'.repeat(64)}`,
        license: { spdx: 'Apache-2.0', restrictions: 'none' }, outputs: { sarif: '/out/result.sarif' },
        scan: { inputs: ['repo', 'archive', 'sbom'], timeout_s: 600, sbom_command: ['osv-scanner', '-L', '/src/sbom.cdx.json'] },
      }],
    }))
    project.lodash = await newProject('veille-lodash')
    project.other = await newProject('veille-other')
    scan.lodash = await newScan(project.lodash, 'done', [{ purl: 'pkg:npm/lodash@4.17.20', ecosystem: 'npm', name: 'lodash', version: '4.17.20' }])
    scan.other = await newScan(project.other, 'done', [{ purl: 'pkg:pypi/django@4.2.1', ecosystem: 'pypi', name: 'django', version: '4.2.1' }])
  })

  afterAll(async () => {
    await db?.drop()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('sans export : rien à importer', async () => {
    await state([])
    expect(await sync()).toEqual([{ feed: 'osv-db', action: 'absent' }, { feed: 'eol', action: 'absent' }])
  })

  it('export osv-db : événements et avis retirés importés, idempotent', async () => {
    await state(['osv-db'])
    await exportFile('osv-db', [
      meta,
      change('GHSA-lodash-0001', 'npm', 'modified', { aliases: ['CVE-2026-1001'], packages: ['lodash'] }),
      change('GHSA-gone-0002', 'npm', 'withdrawn', { withdrawn: '2026-12-11T00:00:00Z', packages: ['left-pad'] }),
      change('PYSEC-2026-3', 'PyPI', 'new', { packages: ['Flask'] }),
      { kind: 'withdrawn', eco: 'npm', id: 'GHSA-gone-0002', withdrawn: '2026-12-11T00:00:00Z', aliases: ['CVE-2026-1002'] },
      '{"kind": "change", "id": "../x"}',
    ])
    const out = await sync()
    expect(out[0]).toEqual({ feed: 'osv-db', action: 'imported', rows: 5, skipped: 1, events: 3 })
    const w = await db.pool.query('SELECT advisory_id, ecosystem, aliases FROM advisories_withdrawn')
    expect(w.rows).toEqual([{ advisory_id: 'GHSA-gone-0002', ecosystem: 'npm', aliases: ['CVE-2026-1002'] }])
    // Même contenu, autre date : rien de nouveau ; changement repris d'un export à l'autre : pas de doublon.
    await exportFile('osv-db', [meta, change('GHSA-lodash-0001', 'npm', 'modified', { aliases: ['CVE-2026-1001'], packages: ['lodash'] })])
    expect((await sync())[0]).toMatchObject({ feed: 'osv-db', action: 'imported', events: 0 })
    expect((await db.pool.query('SELECT count(*)::int AS n FROM advisory_events')).rows[0].n).toBe(3)
    expect((await db.pool.query('SELECT count(*)::int AS n FROM advisories_withdrawn')).rows[0].n).toBe(0)
    await exportFile('osv-db', [
      meta, { kind: 'withdrawn', eco: 'npm', id: 'GHSA-gone-0002', withdrawn: '2026-12-11T00:00:00Z', aliases: ['CVE-2026-1002'] },
    ])
    expect((await sync())[0]).toMatchObject({ action: 'imported', events: 0 })
  })

  it('export sans ligne méta refusé, import précédent gardé', async () => {
    await exportFile('osv-db', [change('GHSA-x-0009', 'npm', 'new')])
    expect((await sync())[0]).toEqual({ feed: 'osv-db', action: 'error', error: 'no-meta' })
    expect((await db.pool.query('SELECT count(*)::int AS n FROM advisories_withdrawn')).rows[0].n).toBe(1)
    // Même fichier en échec : pas relu à chaque passage.
    expect((await sync())[0]).toEqual({ feed: 'osv-db', action: 'error', error: 'no-meta' })
  })

  it('avis retiré : écarté du gate, raison informative, résultat trié non compté', async () => {
    const pid = await newProject('veille-gate')
    const sid = await newScan(pid, 'ingesting')
    const withdrawn = await finding(pid, sid, { rule_id: 'GHSA-gone-0002', vuln_ids: ['GHSA-gone-0002', 'CVE-2026-1002'], package: JSON.stringify({ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', fixed: [] }) })
    let v = await evaluateGate(db.pool, sid)
    expect(v.verdict).toBe('passed')
    expect(v.reasons.find(r => r.code === 'advisory-withdrawn')).toMatchObject({ blocking: false, count: 1, finding_ids: [withdrawn] })
    const live = await finding(pid, sid, { rule_id: 'GHSA-live-0003', vuln_ids: ['CVE-2026-1002'] })
    v = await evaluateGate(db.pool, sid)
    expect(v.verdict).toBe('failed')
    expect(v.reasons.find(r => r.blocking)?.finding_ids).toEqual([live])
    await db.pool.query(`UPDATE findings SET status = 'false-positive' WHERE id = $1`, [withdrawn])
    v = await evaluateGate(db.pool, sid)
    expect(v.reasons.some(r => r.code === 'advisory-withdrawn')).toBe(false)
    // H4 : un paquet malveillant reste bloquant même si son avis est retiré.
    await db.pool.query(`UPDATE findings SET status = 'fixed' WHERE id = $1`, [live])
    const mal = await finding(pid, sid, { rule_id: 'GHSA-gone-0002', malicious: true, severity: 'low' })
    v = await evaluateGate(db.pool, sid)
    expect(v.verdict).toBe('failed')
    expect(v.reasons.find(r => r.blocking)?.finding_ids).toEqual([mal])
    await db.pool.query(`UPDATE findings SET status = 'fixed' WHERE id = $1`, [mal])
    // Fiche résultat : historique par identifiant de règle et alias, drapeau du gate.
    const h = await findingAdvisories(db.pool, withdrawn)
    expect(h?.withdrawn).toMatchObject({ advisory_id: 'GHSA-gone-0002', ecosystem: 'npm', withdrawn_at: '2026-12-11T00:00:00.000Z' })
    expect(h?.events.map(e => [e.advisory_id, e.change])).toEqual([['GHSA-gone-0002', 'withdrawn']])
    const byAlias = await findingAdvisories(db.pool, await finding(pid, sid, { rule_id: 'CVE-2026-1001' }))
    expect(byAlias?.withdrawn).toBeNull()
    expect(byAlias?.events.map(e => e.advisory_id)).toEqual(['GHSA-lodash-0001'])
    expect(await findingAdvisories(db.pool, '00000000-0000-4000-8000-000000000000')).toBeNull()
  })

  it('re-corrélation ciblée : seuls les projets qui utilisent un paquet touché', async () => {
    // Sans module SCA : événements gardés pour plus tard.
    await state(['osv-db'])
    expect(await runTargetedRecorrelation(db.pool, { modulesStateFile: stateFile, catalogIndexFile: catalogFile }, new Date(), () => {})).toBe(0)
    expect((await db.pool.query('SELECT count(*)::int AS n FROM advisory_events WHERE matched_at IS NULL')).rows[0].n).toBe(3)
    await state(['osv-db'], ['osv-scanner'])
    const logs: string[] = []
    expect(await runTargetedRecorrelation(db.pool, { modulesStateFile: stateFile, catalogIndexFile: catalogFile }, new Date(), m => logs.push(m))).toBe(1)
    const queued = await db.pool.query(`SELECT project_id, sbom_source FROM scans WHERE trigger = 'recorrelate'`)
    expect(queued.rows).toEqual([{ project_id: project.lodash, sbom_source: scan.lodash }])
    expect(logs[0]).toMatch(/1 scan\(s\) queued/)
    expect((await db.pool.query('SELECT count(*)::int AS n FROM advisory_events WHERE matched_at IS NULL')).rows[0].n).toBe(0)
    expect(await runTargetedRecorrelation(db.pool, { modulesStateFile: stateFile, catalogIndexFile: catalogFile })).toBe(0)
  })

  it('export eol : purls ramenés à leur base, remplacés à chaque import', async () => {
    await state(['osv-db', 'eol'])
    const rel = (cycle: string, eolFrom: string | null, isEol: boolean | null = null) =>
      ({ cycle, label: cycle, eol_from: eolFrom, is_eol: isEol, is_maintained: null, lts: false, latest: `${cycle}.9` })
    await exportFile('eol', [
      { product: 'django', label: 'Django', category: 'framework', purls: ['pkg:pypi/Django', 'pkg:github/django/django'], cpes: [], releases: [rel('3.2', '2020-01-01', true), rel('4.2', '2099-04-30')] },
      { product: 'angular', label: 'Angular', category: 'framework', purls: ['pkg:npm/%40angular/core'], cpes: [], releases: [rel('17', day(30)), rel('1', '2010-01-01', true)] },
      { product: 'bad name', label: 'x', category: null, purls: [], cpes: [], releases: [rel('1', null)] },
    ])
    expect((await sync())[1]).toEqual({ feed: 'eol', action: 'imported', rows: 2, skipped: 1 })
    const p = await db.pool.query('SELECT product, purls FROM eol_products ORDER BY product')
    expect(p.rows).toEqual([
      { product: 'angular', purls: ['pkg:npm/%40angular/core'] },
      { product: 'django', purls: ['pkg:github/django/django', 'pkg:pypi/django'] },
    ])
  })

  it('fins de vie : résultats à la finalisation, corrigés au changement de cycle', async () => {
    const pid = await newProject('veille-eol')
    const s1 = await newScan(pid, 'ingesting', [
      { purl: 'pkg:pypi/django@3.2.25', ecosystem: 'pypi', name: 'django', version: '3.2.25' },
      { purl: 'pkg:npm/%40angular/core@17.3.0', ecosystem: 'npm', name: '@angular/core', version: '17.3.0' },
      { purl: 'pkg:npm/%40angular/common@17.3.0', ecosystem: 'npm', name: '@angular/common', version: '17.3.0' },
      { purl: 'pkg:npm/express@4.18.2', ecosystem: 'npm', name: 'express', version: '4.18.2' },
    ])
    await finalizeScanFindings(db.pool, s1, { complete: true })
    const f1 = await db.pool.query(
      `SELECT rule_id, severity, category, status, package->>'name' AS pkg, path FROM findings WHERE project_id = $1 AND tool = 'scanoria-eol' ORDER BY rule_id`, [pid])
    expect(f1.rows).toEqual([
      { rule_id: 'scanoria/eol/angular', severity: 'low', category: 'vuln-management', status: 'new', pkg: '@angular/core', path: 'package-lock.json' },
      { rule_id: 'scanoria/eol/django', severity: 'medium', category: 'vuln-management', status: 'new', pkg: 'django', path: 'package-lock.json' },
    ])
    const m1 = await db.pool.query(`SELECT status, results_count FROM scan_modules WHERE scan_id = $1 AND module_id = 'scanoria-eol'`, [s1])
    expect(m1.rows).toEqual([{ status: 'ok', results_count: 2 }])
    expect((await evaluateGate(db.pool, s1)).verdict).toBe('passed')
    await db.pool.query(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [s1])

    const s2 = await newScan(pid, 'ingesting', [
      { purl: 'pkg:pypi/django@4.2.1', ecosystem: 'pypi', name: 'django', version: '4.2.1' },
      { purl: 'pkg:npm/%40angular/core@17.3.0', ecosystem: 'npm', name: '@angular/core', version: '17.3.0' },
    ])
    await finalizeScanFindings(db.pool, s2, { complete: true })
    const f2 = await db.pool.query(`SELECT rule_id, status FROM findings WHERE project_id = $1 AND tool = 'scanoria-eol' ORDER BY rule_id`, [pid])
    expect(f2.rows).toEqual([{ rule_id: 'scanoria/eol/angular', status: 'new' }, { rule_id: 'scanoria/eol/django', status: 'fixed' }])
    await db.pool.query(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [s2])

    // Sans base de fins de vie : rien n'est regardé, donc rien n'est corrigé.
    await db.pool.query('DELETE FROM eol_products')
    const s3 = await newScan(pid, 'ingesting', [{ purl: 'pkg:npm/express@4.18.2', ecosystem: 'npm', name: 'express', version: '4.18.2' }])
    await finalizeScanFindings(db.pool, s3, { complete: true })
    expect((await db.pool.query(`SELECT count(*)::int AS n FROM scan_modules WHERE scan_id = $1 AND module_id = 'scanoria-eol'`, [s3])).rows[0].n).toBe(0)
    const f3 = await db.pool.query(`SELECT status FROM findings WHERE project_id = $1 AND rule_id = 'scanoria/eol/angular'`, [pid])
    expect(f3.rows).toEqual([{ status: 'new' }])
  })

  it('feed désinstallé : tables vidées', async () => {
    await rm(join(dir, 'eol.jsonl.gz'))
    await rm(join(dir, 'osv-db.jsonl.gz'))
    await state([])
    expect(await sync()).toEqual([{ feed: 'osv-db', action: 'cleared' }, { feed: 'eol', action: 'cleared' }])
    expect((await db.pool.query('SELECT count(*)::int AS n FROM advisories_withdrawn')).rows[0].n).toBe(0)
  })
})
