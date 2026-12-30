// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.9, contre un vrai PostgreSQL 16 : la vue « À corriger » masque, en les
// comptant par raison, les résultats traités, annotés dans le code, sans
// correctif connu ou de faible gravité ; jamais un résultat critique, exploité,
// secret, malveillant ou qui bloque le dernier verdict. Les annotations ne sont
// lues que sur la branche par défaut, et la sortie tronquée d'un outil n'empêche
// plus de fermer les résultats périmés des autres.

import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { findingsSummary, listFindings } from '../../server/findings/triage'
import { findingTrends, groupFindings } from '../../server/findings/overview'
import { finalizeScanFindings, ingestModuleOutputs } from '../../server/findings/ingest'
import { closeStaleFindings } from '../../server/findings/stale-findings'
import { collectExport, findingsCsv, findingsJson, withMessages } from '../../server/findings/export'
import { assignCorrelationKeys } from '../../server/findings/correlation'
import { defaultView, noMasked } from '../../server/findings/todo-view'

describe.skipIf(!DATABASE_URL)('vue « À corriger » (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let n = 0

  async function project(): Promise<string> {
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id, default_branch)
       VALUES ($1, $1, 'git', 'https://forge.exemple.test/demo.git', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'main') RETURNING id`,
      [`p-${randomBytes(4).toString('hex')}`])).rows[0]!.id
  }

  async function finding(projectId: string, values: Record<string, unknown>): Promise<string> {
    const row: Record<string, unknown> = { tool: 'opengrep', rule_id: 'r', category: 'sast', severity: 'medium', title: 't', path: 'app/a.py', ...values }
    const cols = Object.keys(row)
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, ${cols.join(', ')})
       VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), ${cols.map((_, i) => `$${i + 2}`).join(', ')}) RETURNING id`,
      [projectId, ...cols.map(c => row[c])])).rows[0]!.id
  }

  const vuln = (id: string, fixed: string[], extra: Record<string, unknown> = {}) => ({
    tool: 'osv-scanner', category: 'sca', severity: 'high', path: 'requirements.txt', vuln_ids: [id],
    package: JSON.stringify({ ecosystem: 'PyPI', name: 'pillow', version: '13.0.0', fixed }), ...extra,
  })

  async function scan(projectId: string, opts: { ref?: string, modules?: string[], pr?: boolean } = {}): Promise<{ id: string, job: string }> {
    const job = crypto.randomUUID()
    const id = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, job_id, started_at, queued_at, pull_request)
       VALUES ($1, $2, 'manual', 50, $3, $4, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', $5, now(), clock_timestamp(), $6) RETURNING id`,
      [projectId, ++n, opts.ref ?? 'main', randomBytes(20).toString('hex'), job, opts.pr ? JSON.stringify({ number: 1, base_sha: 'a'.repeat(40), author: 'x' }) : null])).rows[0]!.id
    for (const m of opts.modules ?? ['opengrep']) await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1.0.0', 'ok')`, [id, m])
    return { id, job }
  }
  const done = (id: string) => db.pool.query(`UPDATE scans SET status = 'done', finished_at = clock_timestamp() WHERE id = $1`, [id])
  const see = (s: string, f: string) => db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [s, f])
  const status = async (id: string) => (await db.pool.query<{ status: string }>('SELECT status FROM findings WHERE id = $1', [id])).rows[0]!.status

  async function ingest(s: { id: string, job: string }, suppressions: unknown) {
    const resultDir = join(root, 'results', s.job)
    await mkdir(resultDir, { recursive: true })
    await writeFile(join(resultDir, 'o.sarif'), JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'o' } }, results: [{
      ruleId: 'regle-sql', level: 'error', message: { text: 'm' }, ...(suppressions ? { suppressions } : {}),
      locations: [{ physicalLocation: { artifactLocation: { uri: 'app/db.py' }, region: { startLine: 3, snippet: { text: 'execute(x)' } } } }],
    }] }] }))
    await ingestModuleOutputs(db.pool, { scanId: s.id, moduleId: 'opengrep', resultDir, outputs: { sarif: 'o.sarif' } })
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-todo-'))
    await writeFile(join(root, 'catalog-index.json'), JSON.stringify({ schema: 1, version: 1, modules: [{ id: 'opengrep', version: '1.0.0', categories: ['sast'] }] }))
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url, NUXT_CATALOG_INDEX_FILE: join(root, 'catalog-index.json') }))
    await db.pool.query(`INSERT INTO vuln_intel (vuln_id, kev) VALUES ('CVE-2026-9003', true)`)
  })

  afterAll(async () => {
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('masque et compte par raison, sans jamais masquer ce qui est grave ou bloquant', async () => {
    const p = await project()
    const s = await scan(p)
    const expected: Record<string, string | null> = {}
    const add = async (reason: string | null, values: Record<string, unknown>) => {
      expected[await finding(p, values)] = reason
    }
    await add(null, {})
    await add('closed', { status: 'false-positive' })
    await add('closed', { status: 'accepted', status_until: '2999-01-01', status_reason: 'motif' })
    await add(null, { status: 'accepted', status_until: '2000-01-01', status_reason: 'motif' })
    await add('closed', { status: 'fixed', severity: 'critical' })
    await add('annotated', { suppressed: true, severity: 'high' })
    await add(null, { suppressed: true, severity: 'critical' })
    await add('minor', { severity: 'low' })
    await add('minor', { severity: 'info' })
    await add(null, { severity: 'low', tool: 'gitleaks', category: 'secrets', secret_type: 'aws' })
    await add(null, { severity: 'low', malicious: true })
    await add('not-applicable', { not_applicable: 'loopback', severity: 'medium' })
    await add(null, { not_applicable: 'loopback', severity: 'critical' })
    // Secret retiré du code : à révoquer (F7), rien à corriger dans le code.
    await add('to-revoke', { status: 'fixed', category: 'secrets', secret_type: 'aws', secret_state: 'to-revoke' })
    await add('closed', { status: 'fixed', category: 'secrets', secret_type: 'aws', secret_state: 'revoked' })
    // Paquet inconnu : on ne sait pas s'il existe un correctif.
    await add(null, { ...vuln('CVE-2026-9007', []), package: null })
    await add('awaiting-fix', vuln('CVE-2026-9001', []))
    await add(null, vuln('CVE-2026-9002', ['13.0.1']))
    await add(null, vuln('CVE-2026-9003', [])) // KEV
    await add(null, vuln('CVE-2026-9004', [], { severity: 'critical' }))
    await add(null, vuln('CVE-2026-9005', [], { tool: 'scanoria-nvd' })) // l'outil ne connaît pas les correctifs
    // Un autre outil connaît le correctif de la même vulnérabilité du même paquet.
    await add(null, vuln('CVE-2026-9006', []))
    await add(null, vuln('CVE-2026-9006', ['13.0.2'], { tool: 'trivy' }))
    // Annoté, mais bloque le dernier verdict.
    const blocking = await finding(p, { suppressed: true, severity: 'high', last_scan_id: s.id })
    expected[blocking] = null
    await db.pool.query(`UPDATE scans SET verdict = 'failed', verdict_details = $2 WHERE id = $1`, [s.id, JSON.stringify({ reasons: [{ blocking: true, finding_ids: [blocking] }] })])

    const all = await listFindings(db.pool, { project_id: p, view: 'all', limit: 100, offset: 0 })
    expect(Object.fromEntries(all.items.map(i => [i.id, i.mask_reason]))).toEqual(expected)
    expect(all.masked).toEqual(noMasked())
    const todo = await listFindings(db.pool, { project_id: p, view: 'todo', limit: 100, offset: 0 })
    const visible = Object.values(expected).filter(r => r === null).length
    expect(todo.total).toBe(visible)
    expect(todo.items.every(i => i.mask_reason === null)).toBe(true)
    expect(todo.masked).toEqual({ ...noMasked(), 'closed': 4, 'to-revoke': 1, 'annotated': 1, 'not-applicable': 1, 'awaiting-fix': 1, 'minor': 2 })
    expect((await listFindings(db.pool, { project_id: p, view: 'annotated', limit: 100, offset: 0 })).total).toBe(1)
    // Filtre « secrets » : le secret retiré du code est demandé, donc affiché.
    const secrets = await listFindings(db.pool, { project_id: p, view: 'todo', secret: true, limit: 100, offset: 0 })
    expect([secrets.total, secrets.masked['to-revoke']]).toEqual([2, 0])
    // Filtre explicite sur une gravité faible : affichée.
    const low = await listFindings(db.pool, { project_id: p, view: 'todo', severity: ['low'], limit: 100, offset: 0 })
    expect([low.total, low.masked.minor]).toEqual([3, 0])
    expect(low.items.map(i => i.mask_reason)).toEqual([null, null, null])

    const g = await groupFindings(db.pool, 'severity', { project_id: p, view: 'todo' })
    expect(g.groups.reduce((a, x) => a + x.total, 0)).toBe(visible)
    // Synthèse : les faibles et informatifs restent comptés ; l'annoté, le « sans objet » et le « sans correctif » non.
    const sum = (await findingsSummary(db.pool)).find(x => x.project_id === p)!
    expect([sum.open, sum.masked]).toEqual([visible + 2, 3])
    const t = (await findingTrends(db.pool, 7)).projects.find(x => x.project_id === p)!
    expect(t.open.at(-1)).toBe(visible + 1) // le faible compte, pas l'informatif

    const exp = await collectExport(db.pool, { project_id: p, view: 'todo' })
    const json = findingsJson(exp, { grouped: false, scan: null, generatedAt: new Date(), view: 'todo' })
    expect(json).toMatchObject({ view: 'todo', total: visible, masked: { annotated: 1 } })
  })

  it('raison bloquante tronquée à 50 résultats : rien de ce qui peut en faire partie n’est masqué', async () => {
    const p = await project()
    const s = await scan(p)
    const verdict = (code: string, severity: string) => db.pool.query(`UPDATE scans SET verdict = 'failed', verdict_details = $2 WHERE id = $1`,
      [s.id, JSON.stringify({ reasons: [{ code, severity, blocking: true, count: 2, finding_ids: [crypto.randomUUID()] }] })])
    const high = await finding(p, { suppressed: true, severity: 'high', last_scan_id: s.id })
    const medium = await finding(p, { suppressed: true, severity: 'medium', last_scan_id: s.id })
    await finding(p, { suppressed: true, severity: 'medium' }) // vu par une autre analyse
    const shown = async () => (await listFindings(db.pool, { project_id: p, view: 'todo', limit: 100, offset: 0 })).items.map(i => i.id).sort()
    await verdict('sast', 'medium')
    expect(await shown()).toEqual([medium])
    await verdict('epss', 'high')
    expect(await shown()).toEqual([high, medium].sort())
  })

  it('1.4.11 : qualité et bonnes pratiques hors de « À corriger », sauf critique, bloquant ou filtre « qualité »', async () => {
    const p = await project()
    const quality = await finding(p, { tool: 'sonar-scanner', category: 'quality', severity: 'high', rule_id: 'typescript:S2871' })
    const critical = await finding(p, { tool: 'sonar-scanner', category: 'quality', severity: 'critical' })
    const health = await finding(p, { tool: 'checkov', category: 'iac', rule_id: 'CKV_DOCKER_2' })
    const cd = await finding(p, { tool: 'trivy', category: 'iac', rule_id: 'DS-0013' })
    const inputs = await finding(p, { tool: 'checkov', category: 'iac', rule_id: 'CKV_GHA_7' })
    const cert = await finding(p, { tool: 'checkov', category: 'iac', rule_id: 'CKV_ANSIBLE_1' })
    // Règle de qualité critique dans un test : bruit des tests ; une faille élevée y reste.
    await finding(p, { tool: 'sonar-scanner', category: 'quality', severity: 'critical', path: 'tests/a.test.ts', rule_id: 'typescript:S2699' })
    const testFlaw = await finding(p, { severity: 'high', path: 'tests/a.test.ts' })
    // Document externe rangé en « qualité » par défaut, règle rattachée à un CWE, test qui bloque le verdict : affichés.
    const external = await finding(p, { tool: 'autre', category: 'quality', severity: 'high', origin: 'external' })
    const withCwe = await finding(p, { tool: 'sonar-scanner', category: 'quality', severity: 'high', cwe: ['CWE-89'] })
    const s = await scan(p)
    const blocking = await finding(p, { tool: 'sonar-scanner', category: 'quality', severity: 'critical', path: 'tests/b.test.ts', last_scan_id: s.id })
    await db.pool.query(`UPDATE scans SET verdict = 'failed', verdict_details = $2 WHERE id = $1`, [s.id, JSON.stringify({ reasons: [{ code: 'critical-score', severity: 'critical', count: 1, blocking: true, finding_ids: [blocking] }] })])
    const all = await listFindings(db.pool, { project_id: p, view: 'all', limit: 50, offset: 0 })
    expect(Object.fromEntries(all.items.map(i => [i.id, i.mask_reason]))).toEqual({
      [quality]: 'practice', [critical]: null, [health]: 'practice', [cd]: 'practice', [inputs]: 'practice', [cert]: null, [testFlaw]: null, [external]: null, [withCwe]: null, [blocking]: null,
    })
    expect(all.tests_hidden).toBe(1)
    const todo = await listFindings(db.pool, { project_id: p, view: 'todo', limit: 50, offset: 0 })
    expect([todo.total, todo.masked.practice]).toEqual([6, 4])
    expect((await listFindings(db.pool, { project_id: p, view: 'todo', category: 'quality', limit: 50, offset: 0 })).total).toBe(5)
    // Les compteurs de la synthèse gardent la qualité.
    expect((await findingsSummary(db.pool)).find(x => x.project_id === p)!.open).toBe(10)
  })

  it('1.4.11 : avis déjà corrigé dans la version installée, seulement si un autre outil a regardé sans rien voir', async () => {
    const p = await project()
    const seen = await scan(p, { modules: ['osv-scanner', 'trivy'] })
    const alone = await scan(p, { modules: ['osv-scanner'] })
    let k = 0
    const add = async (version: string, fixed: string[], extra: Record<string, unknown> = {}) => {
      const id = `CVE-2026-95${String(++k).padStart(2, '0')}`
      const f = await finding(p, { ...vuln(id, []), package: JSON.stringify({ ecosystem: 'npm', name: 'cadre', version, fixed }), last_scan_id: seen.id, ...extra })
      await assignCorrelationKeys(db.pool, [f])
      return f
    }
    const expected = {
      [await add('4.7.1', ['4.6.2'])]: 'already-fixed',
      [await add('4.7.1', ['3.21.7', '4.6.2'])]: 'already-fixed',
      [await add('4.6.2', ['4.6.2'])]: 'already-fixed',
      [await add('4.7.1', ['4.6.2', '4.8.0'])]: null, // réintroduite, corrigée plus tard dans la même branche
      [await add('4.7.1', ['3.21.7'])]: null, // branche 4 jamais corrigée
      [await add('10.5.0', ['13.0.7', '14.0.2'])]: null,
      [await add('0.18.2', ['0.17.3'])]: null, // branche 0.x : chaque mineure peut rompre
      [await add('4.7.1-rc.1', ['4.6.2'])]: null,
      [await add('4.7.1', ['4.6.2'], { last_scan_id: alone.id })]: null, // personne pour contredire
      [await add('4.7.1', ['4.6.2'], { severity: 'critical' })]: null,
    }
    // Trivy signale aussi la faille : elle reste affichée.
    const both = await add('4.7.1', ['4.6.2'])
    const trivy = await finding(p, { ...vuln(`CVE-2026-95${k}`, []), tool: 'trivy', package: JSON.stringify({ ecosystem: 'npm', name: 'cadre', version: '4.7.1', fixed: ['4.6.2'] }), last_scan_id: seen.id })
    await assignCorrelationKeys(db.pool, [trivy])
    const all = await listFindings(db.pool, { project_id: p, view: 'all', limit: 50, offset: 0 })
    expect(Object.fromEntries(all.items.map(i => [i.id, i.mask_reason]))).toEqual({ ...expected, [both]: null, [trivy]: null })
  })

  it('1.4.11 : CVE et GHSA d’une même faille recoupés, une ligne par composant avec la version qui corrige tout', async () => {
    const p = await project()
    const pkg = (fixed: string[], version = '7.5.24') => JSON.stringify({ ecosystem: 'npm', name: 'archive', version, fixed })
    const add = (tool: string, ids: string[], fixed: string[], extra: Record<string, unknown> = {}) =>
      finding(p, { tool, category: 'sca', severity: 'high', path: 'pnpm-lock.yaml', vuln_ids: ids, rule_id: ids[0], package: pkg(fixed), ...extra })
    // Grype est lu avant OSV-Scanner : il ne connaît que le GHSA.
    const grype = await add('grype', ['GHSA-aaaa-aaaa-aaaa'], ['8.0.0'])
    await assignCorrelationKeys(db.pool, [grype])
    const trivy = await add('trivy', ['CVE-2026-9601'], ['8.0.0'])
    await assignCorrelationKeys(db.pool, [trivy])
    const osv = await add('osv-scanner', ['CVE-2026-9601', 'GHSA-aaaa-aaaa-aaaa'], ['8.0.0'])
    await assignCorrelationKeys(db.pool, [osv])
    const keys = (await db.pool.query<{ correlation_key: string }>('SELECT DISTINCT correlation_key FROM findings WHERE id = ANY($1::uuid[])', [[grype, trivy, osv]])).rows
    expect(keys).toHaveLength(1)
    // CVE connu par la base OSV seulement ; un avis qui couvre deux CVE n'est pas rapproché.
    await db.pool.query(`INSERT INTO advisory_events (source, ecosystem, advisory_id, change, aliases, seen_at) VALUES
      ('osv', 'npm', 'GHSA-bbbb-bbbb-bbbb', 'new', '{CVE-2026-9602}', now()), ('osv', 'npm', 'GHSA-cccc-cccc-cccc', 'new', '{CVE-2026-9603,CVE-2026-9604}', now())`)
    const viaOsv = await add('grype', ['GHSA-bbbb-bbbb-bbbb'], ['7.6.0', '8.0.2'], { severity: 'medium' })
    const cve = await add('trivy', ['CVE-2026-9602'], ['8.0.2'], { severity: 'medium' })
    const two = await add('grype', ['GHSA-cccc-cccc-cccc'], ['8.0.1'], { severity: 'medium' })
    const alone = await add('trivy', ['CVE-2026-9603'], ['8.0.1'], { severity: 'medium' })
    await assignCorrelationKeys(db.pool, [viaOsv, cve, two, alone])
    // Autre version installée, et paquet malveillant : leur propre ligne.
    await add('trivy', ['CVE-2026-9601'], ['8.0.0'], { package: pkg(['8.0.0'], '6.0.0') })
    await add('osv-scanner', ['MAL-2026-1'], [], { malicious: true })

    const q = { project_id: p, view: 'todo' as const, grouped: true, limit: 50, offset: 0 }
    expect((await listFindings(db.pool, q)).total).toBe(6)
    const res = await listFindings(db.pool, { ...q, by_package: true })
    expect(res.total).toBe(3)
    const row = res.items.find(i => i.component && i.component.vulnerabilities > 1)!
    expect(row.severity).toBe('high')
    expect(row.component).toEqual({
      vulnerabilities: 4, tools: ['grype', 'osv-scanner', 'trivy'], fix_version: '8.0.1',
      vuln_ids: ['CVE-2026-9601', 'CVE-2026-9602', 'CVE-2026-9603', 'GHSA-aaaa-aaaa-aaaa', 'GHSA-bbbb-bbbb-bbbb', 'GHSA-cccc-cccc-cccc'],
    })
    expect(res.items.find(i => i.malicious)!.component).toBeUndefined()

    // Une vulnérabilité exploitée représente toujours la ligne, même moins grave.
    const kev = await add('trivy', ['CVE-2026-9003'], [], { severity: 'medium' })
    const again = await listFindings(db.pool, { ...q, by_package: true })
    const top = again.items.find(i => i.id === kev)!
    expect(top.component).toMatchObject({ vulnerabilities: 5, fix_version: null })

    const exp = await withMessages(db.pool, await collectExport(db.pool, { project_id: p, view: 'todo', grouped: true, by_package: true }))
    const json = findingsJson(exp, { grouped: true, scan: null, generatedAt: new Date(), view: 'todo' }) as { items: { component?: unknown, vulnerabilities: string[] }[] }
    expect(json.items.find(i => i.vulnerabilities.includes('CVE-2026-9003'))).toMatchObject({ component: { vulnerabilities: 5, fix_version: null }, message: null })
    expect(findingsCsv(exp.items).split('\r\n')[0]).toContain('"fix_version","vulnerability_count"')
  })

  it('un groupe recoupé n’est masqué que si tous ses membres le sont', async () => {
    const p = await project()
    const key = (c: string) => c.repeat(64)
    await finding(p, { suppressed: true, correlation_key: key('a') })
    await finding(p, { tool: 'semgrep', correlation_key: key('a') })
    await finding(p, { suppressed: true, correlation_key: key('b') })
    await finding(p, { status: 'fixed', tool: 'semgrep', correlation_key: key('b') })
    const r = await listFindings(db.pool, { project_id: p, view: 'todo', grouped: true, limit: 10, offset: 0 })
    expect(r.total).toBe(1)
    expect(r.masked).toEqual({ ...noMasked(), annotated: 1 })
  })

  it('annotation du code : lue sur la branche par défaut seulement, retirée avec elle', async () => {
    const p = await project()
    const flag = async () => (await db.pool.query<{ suppressed: boolean }>('SELECT suppressed FROM findings WHERE project_id = $1', [p])).rows.map(r => r.suppressed)
    const inSource = [{ kind: 'inSource' }]
    await ingest(await scan(p, { ref: 'feat/x', pr: true }), inSource)
    expect(await flag()).toEqual([false])
    await ingest(await scan(p), inSource)
    expect(await flag()).toEqual([true])
    await ingest(await scan(p, { ref: 'feat/y' }), null)
    expect(await flag()).toEqual([true])
    await ingest(await scan(p), [{ kind: 'inSource', status: 'underReview' }])
    expect(await flag()).toEqual([false])
  })

  it('sortie tronquée : seul l’outil concerné ne prouve plus l’absence d’un résultat', async () => {
    const p = await project()
    const osv = await finding(p, vuln('CVE-2026-9100', ['14.0.0']))
    const bandit = await finding(p, { tool: 'bandit' })
    const modules = ['osv-scanner', 'bandit']
    const first = await scan(p, { modules })
    await see(first.id, osv)
    await see(first.id, bandit)
    await done(first.id)
    const truncate = (id: string) => db.pool.query(`UPDATE scans SET coverage = '{"gaps": [{"kind": "output-truncated", "module": "bandit"}]}' WHERE id = $1`, [id])
    // Fermeture ordinaire.
    const second = await scan(p, { modules })
    await truncate(second.id)
    expect((await finalizeScanFindings(db.pool, second.id, { complete: true })).fixedCount).toBe(1)
    await done(second.id)
    expect([await status(osv), await status(bandit)]).toEqual(['fixed', 'new'])
    // Fermeture des résultats périmés (tour horaire).
    await db.pool.query(`UPDATE findings SET status = 'new' WHERE id = $1`, [osv])
    expect(await closeStaleFindings(db.pool, p)).toBe(1)
    expect([await status(osv), await status(bandit)]).toEqual(['fixed', 'new'])
  })

  it('vue par défaut d’une requête', () => {
    expect(defaultView({})).toBe('todo')
    expect(defaultView({ status: ['fixed'] })).toBe('all')
    expect(defaultView({ scan_id: 'x' })).toBe('all')
    expect(defaultView({ scan_id: 'x', view: 'todo' })).toBe('todo')
  })
})
