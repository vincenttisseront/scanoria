// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.3 (W3, W5, W16, docs/VEILLE.md) contre un vrai PostgreSQL 16 : import des
// exports cert-fr et nvd-cpe du helper (lignes invalides ignorées, CVE réécrites
// seulement si modifiées, absentes retirées) ; résumé CERT-FR par CVE et alerte
// comptée comme exploitation avérée ; CPE des composants « generic » du SBOM
// rapprochés du NVD à la finalisation (scanoria-nvd), informatifs dans le gate
// tant que non confirmés ; produits déclarés hors SBOM (API, droits, audit,
// propositions, CVE et publications rapprochées, résultats à l'analyse
// suivante) ; couverture « generic-cpe » ; références CERT-FR dans la Veille.

import { randomUUID } from 'node:crypto'
import { mkdtemp, rm, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { syncAdvisories, advisoryStatus } from '../../server/intel/advisories'
import { ingestSbom } from '../../server/sbom/ingest'
import { finalizeScanFindings } from '../../server/findings/ingest'
import { evaluateGate } from '../../server/gates/evaluate'
import { findingThreat } from '../../server/findings/threat'

const gz = (rows: unknown[]) => gzipSync(rows.map(r => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n')
const day = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10)

describe.skipIf(!DATABASE_URL)('veille 1.3.3 : CERT-FR, NVD par CPE, produits hors SBOM (PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let operator: Client
  let viewer: Client
  let dir: string
  let stateFile: string
  let projectId: string
  let number = 0
  let tick = 0

  const q = async <T = Record<string, unknown>>(sql: string, params: unknown[] = []) => (await h.db.pool.query(sql, params)).rows as T[]
  async function state(feeds: string[]) {
    await writeFile(stateFile, JSON.stringify({
      modules: [], operations: [],
      feeds: feeds.map(id => ({ id, updated_at: '2026-12-12T06:00:00Z', checked_at: '2026-12-12T06:00:00Z', size_mb: 1, status: 'ok', error: null })),
    }))
  }
  async function exportFile(feed: string, rows: unknown[]) {
    const file = join(dir, `${feed}.jsonl.gz`)
    await writeFile(file, gz(rows))
    tick += 10
    const t = new Date(Date.UTC(2026, 11, 12, 6, 0, tick))
    await utimes(file, t, t)
  }
  const sync = () => syncAdvisories(h.db.pool, { modulesStateFile: stateFile, exportDir: dir, now: new Date('2026-12-12T07:00:00Z') })

  async function newScan(): Promise<string> {
    const id = (await q<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at, plan)
       VALUES ($1, $2, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting',
               gen_random_uuid(), now(), '{"modules": [{"id": "syft"}]}') RETURNING id`, [projectId, ++number]))[0]!.id
    await q(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'syft', '1.0.0', 'ok')`, [id])
    return id
  }
  const sbom = (components: unknown[]) => ({ bomFormat: 'CycloneDX', specVersion: '1.6', components })
  const SERVEUR = { type: 'application', name: 'serveur', version: '2.4.1', purl: 'pkg:generic/serveur@2.4.1',
    cpe: 'cpe:2.3:a:exemple:serveur:2.4.1:*:*:*:*:*:*:*', properties: [{ name: 'syft:location:0:path', value: '/opt/serveur/bin/serveur' }] }
  const OUTIL = { type: 'application', name: 'outil', version: '1.0', properties: [{ name: 'syft:cpe23', value: 'cpe:2.3:a:exemple:outil:1.0:*:*:*:*:*:*:*' }] }
  const LODASH = { type: 'library', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', cpe: 'cpe:2.3:a:exemple:serveur:2.4.1:*:*:*:*:*:*:*' }

  const nvd = (id: string, m: Record<string, string>[], extra: Record<string, unknown> = {}) =>
    ({ vuln_id: id, lm: '2026-12-10T08:00:00', status: 'analyzed', cvss: 9.8, cvss_version: '3.1', m: m.map(x => ({ p: 'a', ...x })), ...extra })
  const NVD = [
    nvd('CVE-2026-3001', [{ v: 'exemple', n: 'serveur', si: '2.0', ee: '2.4.5' }]),
    nvd('CVE-2026-3002', [{ v: 'exemple', n: 'serveur', ver: '2.4.1' }], { cvss: 5.3 }),
    nvd('CVE-2026-3003', [{ v: 'exemple', n: 'serveur', ee: '2.0' }]),
    nvd('CVE-2026-3004', [{ v: 'exemple', n: 'outil', ver: '1.0' }], { cvss: undefined, cvss_version: undefined, status: 'awaiting' }),
    nvd('CVE-2026-3009', [{ v: 'postgresql', n: 'postgresql', si: '16.0', ee: '16.9' }], { cvss: 8.8 }),
  ]

  beforeAll(async () => {
    h = await startHarness('veille-produits')
    admin = await h.login('p-admin', 'admin')
    operator = await h.login('p-operator', 'operator')
    viewer = await h.login('p-viewer', 'viewer')
    dir = await mkdtemp(join(tmpdir(), 'scanoria-veille-produits-'))
    stateFile = join(dir, 'state.json')
    projectId = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, detection)
       VALUES ('produits', 'Produits', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $1) RETURNING id`,
      [JSON.stringify({ languages: ['python'], ci: [{ kind: 'jenkins', path: 'Jenkinsfile' }], iac: { terraform: false, kubernetes: true, helm: false, ansible: false } })]))[0]!.id
  })

  afterAll(async () => {
    await h?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('sans export : rien à importer, sources jamais importées', async () => {
    await state([])
    expect(await sync()).toEqual([{ feed: 'cert-fr', action: 'absent' }, { feed: 'nvd-cpe', action: 'absent' }, { feed: 'csaf', action: 'absent' }])
    expect((await advisoryStatus(h.db.pool)).map(s => [s.id, s.imported_at])).toEqual([['cert-fr', null], ['nvd-cpe', null], ['csaf', null]])
  })

  it('export CERT-FR : publications, résumé par CVE, alerte comptée comme exploitation', async () => {
    await state(['cert-fr', 'nvd-cpe'])
    await exportFile('cert-fr', [
      { ref: 'CERTFR-2026-AVI-0101', kind: 'avis', title: 'Multiples vulnérabilités dans Serveur Exemple', first: day(-12), revised: day(-11),
        cves: ['CVE-2026-3001', 'CVE-2026-3002'], products: [{ product: 'Serveur Exemple versions 2.x antérieures à 2.4.5', vendor: 'Exemple' }] },
      { ref: 'CERTFR-2026-ALE-001', kind: 'alerte', title: 'Vulnérabilité dans Serveur Exemple', first: day(-10), revised: day(-9),
        cves: ['CVE-2026-3001'], products: [{ product: 'Serveur Exemple 2.4' }] },
      { ref: 'CERTFR-2026-AVI-0102', kind: 'avis', title: 'Vulnérabilité dans PostgreSQL', first: day(-6), revised: day(-5),
        cves: ['CVE-2026-3009'], products: [{ product: 'PostgreSQL versions 16.x antérieures à 16.9' }] },
      'pas du json',
      { ref: 'CERTFR-2026-XYZ-1', kind: 'avis', title: 't', first: day(-1), revised: day(-1), cves: [], products: [] },
      { ref: 'CERTFR-2026-AVI-0103', kind: 'alerte', title: 't', first: day(-1), revised: day(-1), cves: [], products: [] },
    ])
    const out = await sync()
    expect(out[0]).toMatchObject({ feed: 'cert-fr', action: 'imported', rows: 3, skipped: 3 })
    expect(await q(`SELECT ref, kind, cves FROM certfr_publications ORDER BY ref`)).toEqual([
      { ref: 'CERTFR-2026-ALE-001', kind: 'alerte', cves: ['CVE-2026-3001'] },
      { ref: 'CERTFR-2026-AVI-0101', kind: 'avis', cves: ['CVE-2026-3001', 'CVE-2026-3002'] },
      { ref: 'CERTFR-2026-AVI-0102', kind: 'avis', cves: ['CVE-2026-3009'] },
    ])
    const intel = await q<{ vuln_id: string, certfr: Record<string, unknown> }>(`SELECT vuln_id, certfr FROM vuln_intel WHERE certfr IS NOT NULL ORDER BY vuln_id`)
    expect(intel.map(r => r.vuln_id)).toEqual(['CVE-2026-3001', 'CVE-2026-3002', 'CVE-2026-3009'])
    expect(intel[0]!.certfr).toEqual({ refs: ['CERTFR-2026-ALE-001', 'CERTFR-2026-AVI-0101'], count: 2, alert: 'CERTFR-2026-ALE-001', alert_open: true, first: day(-12) })
    expect(intel[1]!.certfr).toMatchObject({ count: 1, alert: null, alert_open: false })
    // Même fichier : rien à refaire.
    expect((await sync())[0]).toEqual({ feed: 'cert-fr', action: 'unchanged' })
  })

  it('export NVD : CVE et critères CPE ; réimport partiel, CVE disparue retirée', async () => {
    await exportFile('nvd-cpe', [...NVD, { vuln_id: 'CVE-2026-3999', lm: 'hier', status: 'analyzed', m: [] }])
    const out = await sync()
    expect(out[1]).toMatchObject({ feed: 'nvd-cpe', action: 'imported', rows: 5, skipped: 1, changed: 5, cleared: 0 })
    expect(await q(`SELECT vuln_id, status, cvss, cvss_version FROM nvd_cves ORDER BY vuln_id`)).toEqual([
      { vuln_id: 'CVE-2026-3001', status: 'analyzed', cvss: 9.8, cvss_version: '3.1' },
      { vuln_id: 'CVE-2026-3002', status: 'analyzed', cvss: 5.3, cvss_version: '3.1' },
      { vuln_id: 'CVE-2026-3003', status: 'analyzed', cvss: 9.8, cvss_version: '3.1' },
      { vuln_id: 'CVE-2026-3004', status: 'awaiting', cvss: null, cvss_version: null },
      { vuln_id: 'CVE-2026-3009', status: 'analyzed', cvss: 8.8, cvss_version: '3.1' },
    ])
    expect((await q(`SELECT count(*)::int AS n FROM nvd_cpe_matches`))[0]).toEqual({ n: 5 })
    // CVE-2026-3003 rejetée (absente), CVE-2026-3002 modifiée ; les autres ne sont pas réécrites.
    // CVE-2026-3005 : critères tronqués par le helper, produit gardé sans version (« u »).
    const truncatedCve = { ...nvd('CVE-2026-3005', [{ v: 'exemple', n: 'autre', ver: '1.0' }]), truncated: true }
    truncatedCve.m.push({ p: 'a', v: 'exemple', n: 'inconnu', u: true } as unknown as typeof truncatedCve.m[number])
    await exportFile('nvd-cpe', [...NVD.filter(r => r.vuln_id !== 'CVE-2026-3003').map(r => (r.vuln_id === 'CVE-2026-3002' ? { ...r, lm: '2026-12-11T08:00:00', cvss: 6.1 } : r)), truncatedCve])
    expect((await sync())[1]).toMatchObject({ action: 'imported', rows: 5, changed: 2, cleared: 1 })
    expect((await q(`SELECT cvss FROM nvd_cves WHERE vuln_id = 'CVE-2026-3002'`))[0]).toEqual({ cvss: 6.1 })
    expect(await q(`SELECT c.truncated, m.product, m.version, m.unknown FROM nvd_cves c JOIN nvd_cpe_matches m USING (vuln_id)
                     WHERE vuln_id = 'CVE-2026-3005' ORDER BY m.product`)).toEqual([
      { truncated: true, product: 'autre', version: '1.0', unknown: false },
      { truncated: true, product: 'inconnu', version: null, unknown: true },
    ])
    expect((await q(`SELECT count(*)::int AS n FROM nvd_cpe_matches WHERE vuln_id = 'CVE-2026-3003'`))[0]).toEqual({ n: 0 })
  })

  it('SBOM : CPE gardés ; résultats scanoria-nvd à la finalisation, informatifs dans le gate tant que non confirmés', async () => {
    const s1 = await newScan()
    const cov = await ingestSbom(h.db.pool, { scanId: s1, projectId, doc: sbom([SERVEUR, OUTIL, LODASH]) })
    expect(cov).toMatchObject({ components: 3, ignored_no_purl: 0, from_cpe: 1 })
    expect(await q(`SELECT purl, cardinality(cpes)::int AS n FROM sbom_components WHERE scan_id = $1 ORDER BY purl`, [s1])).toEqual([
      { purl: 'pkg:generic/outil@1.0', n: 1 }, { purl: 'pkg:generic/serveur@2.4.1', n: 1 }, { purl: 'pkg:npm/lodash@4.17.21', n: 0 },
    ])
    await finalizeScanFindings(h.db.pool, s1, { complete: true })
    const f = await q<{ id: string, rule_id: string, severity: string, pkg: string, path: string | null }>(
      `SELECT id::text, rule_id, severity, package->>'name' AS pkg, path FROM findings WHERE project_id = $1 AND tool = 'scanoria-nvd' ORDER BY rule_id`, [projectId])
    expect(f.map(x => [x.rule_id, x.severity, x.pkg])).toEqual([
      ['CVE-2026-3001', 'critical', 'serveur'], ['CVE-2026-3002', 'medium', 'serveur'], ['CVE-2026-3004', 'medium', 'outil'],
    ])
    expect(f[0]!.path).toBe('opt/serveur/bin/serveur')
    const m = await q<{ status: string, results_count: number, feeds: { id: string }[] }>(
      `SELECT status, results_count, feeds FROM scan_modules WHERE scan_id = $1 AND module_id = 'scanoria-nvd'`, [s1])
    expect(m).toEqual([{ status: 'ok', results_count: 3, feeds: [{ id: 'nvd-cpe', version: null, updated_at: '2026-12-12T06:00:00Z' }] }])

    let v = await evaluateGate(h.db.pool, s1)
    expect(v.verdict).toBe('passed')
    expect(v.reasons.find(r => r.code === 'cpe-match')).toMatchObject({ blocking: false, count: 3, severity: 'critical' })
    await q(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, [f[0]!.id])
    v = await evaluateGate(h.db.pool, s1)
    expect(v.verdict).toBe('failed')
    expect(v.reasons.find(r => r.code === 'cpe-match')).toMatchObject({ count: 2 })

    // Fiche « menace réelle » : alerte CERT-FR = exploitation avérée, note du NVD.
    const t = await findingThreat(h.db.pool, f[0]!.id)
    expect(t).toMatchObject({ maturity: 3, exploited: true })
    expect(t!.vulns[0]).toMatchObject({ vuln_id: 'CVE-2026-3001', certfr: { alert: 'CERTFR-2026-ALE-001' }, nvd: { status: 'analyzed', cvss: 9.8, cvss_version: '3.1' } })
    const t4 = await findingThreat(h.db.pool, f[2]!.id)
    expect(t4!.vulns).toEqual([expect.objectContaining({ vuln_id: 'CVE-2026-3004', kev: false, certfr: null, nvd: { status: 'awaiting', cvss: null, cvss_version: null } })])
    expect(t!.sources.map(s => s.id).slice(-3)).toEqual(['cert-fr', 'nvd-cpe', 'csaf'])
    await q(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [s1])
  })

  it('page Veille : références CERT-FR affichées et cherchables, alerte = haut risque', async () => {
    const r = await h.call('/api/veille?sort=risk', { client: viewer })
    expect(r.status).toBe(200)
    const item = r.data.items.find((i: { key: string }) => i.key === 'CVE-2026-3001')
    expect(item).toMatchObject({ certfr: ['CERTFR-2026-ALE-001', 'CERTFR-2026-AVI-0101'], risk: ['exploited'] })
    expect(r.data.items.find((i: { key: string }) => i.key === 'CVE-2026-3004').certfr).toEqual([])
    const s = await h.call('/api/veille?q=CERTFR-2026-ALE', { client: viewer })
    expect(s.data.items.map((i: { key: string }) => i.key)).toEqual(['CVE-2026-3001'])
  })

  it('produits déclarés : droits, audit, CVE du NVD et publications CERT-FR rapprochées', async () => {
    const body = { project_id: projectId, vendor: 'PostgreSQL', product: 'postgresql', version: '16.4', label: 'PostgreSQL', suggested_from: 'language:python' }
    expect((await h.call('/api/veille/products', { method: 'POST', client: viewer, json: body })).status).toBe(403)
    const created = await h.call('/api/veille/products', { method: 'POST', client: operator, json: body })
    expect(created.status).toBe(201)
    expect(created.data).toMatchObject({ vendor: 'postgresql', version: '16.4', nvd: { matched: 1, items: [{ vuln_id: 'CVE-2026-3009', cvss: 8.8, severity: 'high' }] } })
    expect(created.data.certfr.map((c: { ref: string }) => c.ref)).toEqual(['CERTFR-2026-AVI-0102'])
    // Redéclaré : version mise à jour, pas de doublon.
    const again = await h.call('/api/veille/products', { method: 'POST', client: operator, json: { ...body, version: '16.9' } })
    expect(again.status).toBe(201)
    expect(again.data.id).toBe(created.data.id)
    expect(again.data.nvd.matched).toBe(0)
    await h.call('/api/veille/products', { method: 'POST', client: operator, json: body })
    // Invalides et appliance réservée aux administrateurs.
    expect((await h.call('/api/veille/products', { method: 'POST', client: operator, json: { ...body, vendor: 'a b' } })).status).toBe(400)
    expect((await h.call('/api/veille/products', { method: 'POST', client: operator, json: { ...body, project_id: randomUUID() } })).status).toBe(404)
    const appliance = { project_id: null, vendor: 'f5', product: 'nginx', version: null, label: 'nginx' }
    expect((await h.call('/api/veille/products', { method: 'POST', client: operator, json: appliance })).status).toBe(403)
    const nginx = await h.call('/api/veille/products', { method: 'POST', client: admin, json: appliance })
    expect(nginx.status).toBe(201)
    expect(nginx.data).toMatchObject({ project_id: null, nvd: null, nvd_known: 0, certfr: [] })

    const list = await h.call(`/api/veille/products?project_id=${projectId}`, { client: viewer })
    expect(list.data.items.map((p: { product: string }) => p.product)).toEqual(['postgresql'])
    expect((await h.call('/api/veille/products', { client: viewer })).data.items.map((p: { product: string }) => p.product)).toEqual(['nginx'])
    expect((await h.call('/api/veille/products?project_id=x', { client: viewer })).status).toBe(400)

    // Propositions : détection du projet, appliance (versions connues) ; déjà déclarés écartés.
    const sp = await h.call(`/api/veille/products/suggestions?project_id=${projectId}`, { client: viewer })
    expect(sp.data.items.map((s: { suggested_from: string }) => s.suggested_from)).toEqual(['language:python', 'ci:jenkins', 'iac:kubernetes'])
    const sa = await h.call('/api/veille/products/suggestions', { client: viewer })
    expect(sa.data.items.map((s: { product: string }) => s.product)).toEqual(['postgresql', 'node.js', 'podman'])
    expect(sa.data.items[0].version).toMatch(/^\d+(\.\d+)*$/)
    expect((await h.call(`/api/veille/products/suggestions?project_id=${randomUUID()}`, { client: viewer })).status).toBe(404)

    // Retrait : opérateur pour le projet, administrateur pour l'appliance.
    expect((await h.call(`/api/veille/products/${nginx.data.id}`, { method: 'DELETE', client: operator })).status).toBe(403)
    expect((await h.call(`/api/veille/products/${nginx.data.id}`, { method: 'DELETE', client: admin })).status).toBe(200)
    expect((await h.call(`/api/veille/products/${nginx.data.id}`, { method: 'DELETE', client: admin })).status).toBe(404)
    expect((await h.call('/api/veille/products/pas-un-id', { method: 'DELETE', client: admin })).status).toBe(404)
    const audit = await q<{ action: string, n: number }>(
      `SELECT action, count(*)::int AS n FROM audit_log WHERE action LIKE 'veille.product%' GROUP BY action ORDER BY action`)
    expect(audit).toEqual([{ action: 'veille.product', n: 4 }, { action: 'veille.product.remove', n: 1 }])
  })

  it('produit déclaré avec version : résultat à l’analyse suivante, corrigé une fois retiré', async () => {
    const s2 = await newScan()
    await ingestSbom(h.db.pool, { scanId: s2, projectId, doc: sbom([SERVEUR]) })
    await finalizeScanFindings(h.db.pool, s2, { complete: true })
    const rows = await q<{ rule_id: string, status: string, eco: string }>(
      `SELECT rule_id, status, package->>'ecosystem' AS eco FROM findings WHERE project_id = $1 AND tool = 'scanoria-nvd' ORDER BY rule_id, eco`, [projectId])
    expect(rows).toEqual([
      { rule_id: 'CVE-2026-3001', status: 'confirmed', eco: 'generic' },
      { rule_id: 'CVE-2026-3002', status: 'new', eco: 'generic' },
      { rule_id: 'CVE-2026-3004', status: 'fixed', eco: 'generic' },
      { rule_id: 'CVE-2026-3009', status: 'new', eco: 'product' },
    ])
    await q(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [s2])
    const id = (await q<{ id: string }>(`SELECT id::text FROM declared_products WHERE project_id = $1`, [projectId]))[0]!.id
    expect((await h.call(`/api/veille/products/${id}`, { method: 'DELETE', client: operator })).status).toBe(200)
    const s3 = await newScan()
    await ingestSbom(h.db.pool, { scanId: s3, projectId, doc: sbom([SERVEUR]) })
    await finalizeScanFindings(h.db.pool, s3, { complete: true })
    expect((await q(`SELECT status FROM findings WHERE project_id = $1 AND rule_id = 'CVE-2026-3009'`, [projectId]))[0]).toEqual({ status: 'fixed' })
    await q(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [s3])
  })

  it('couverture : composants à CPE couverts par le NVD quand sa base est utilisable', async () => {
    // 1.3.6 (W19) : date récente, une base plus vieille que son seuil ne couvre plus rien.
    await h.setModules({ modules: [], operations: [], feeds: [{ id: 'nvd-cpe', updated_at: new Date(Date.now() - 3_600_000).toISOString(), size_mb: 1, status: 'ok' }] }, { version: 1, modules: [] })
    const c = await h.call('/api/veille/coverage', { client: viewer })
    expect(c.status).toBe(200)
    expect(c.data.sources.find((s: { id: string }) => s.id === 'nvd')).toMatchObject({ scanner: null, scanner_active: true, active: true, types: ['generic-cpe'] })
    expect(c.data.ecosystems).toEqual([{ type: 'generic-cpe', components: 1, projects: 1, sources: ['nvd'] }])
    // Base absente (mais déclarée : la boucle de la console n'efface rien pendant le test).
    await h.setModules({ modules: [], operations: [], feeds: [{ id: 'nvd-cpe', updated_at: null, size_mb: null, status: 'missing' }] }, { version: 1, modules: [] })
    const off = await h.call('/api/veille/coverage', { client: viewer })
    expect(off.data.totals).toEqual({ components: 1, covered: 0, uncovered: 1 })
  })

  it('feeds désinstallés : tables vidées, résumé CERT-FR effacé', async () => {
    await rm(join(dir, 'cert-fr.jsonl.gz'))
    await rm(join(dir, 'nvd-cpe.jsonl.gz'))
    await state([])
    expect(await sync()).toEqual([{ feed: 'cert-fr', action: 'cleared', cleared: 3 }, { feed: 'nvd-cpe', action: 'cleared', cleared: 5 }, { feed: 'csaf', action: 'absent' }])
    expect(await q(`SELECT count(*)::int AS n FROM vuln_intel WHERE certfr IS NOT NULL`)).toEqual([{ n: 0 }])
    expect(await q(`SELECT count(*)::int AS n FROM nvd_cpe_matches`)).toEqual([{ n: 0 }])
  })
})
