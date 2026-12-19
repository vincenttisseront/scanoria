// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.4 (W6, docs/VEILLE.md) contre un vrai PostgreSQL 16 : import de l'export
// csaf du helper (lignes invalides ignorées, documents réécrits seulement si
// leur horodatage change, absents retirés) ; résumé par CVE dans
// vuln_intel.csaf ; déclarations « non affecté » rapprochées d'un résultat
// (type, nom avec espace de noms ou nom seul d'un paquet de système, version
// sans époque, jamais pour un paquet malveillant) ; demande d'exception d'après
// l'éditeur (operator, une seule, auteur du commit noté), approuvée ensuite seulement par un administrateur ; avis
// CSAF dans la fiche, la Veille (recherche comprise) et les produits déclarés ;
// feed désinstallé.

import { mkdtemp, rm, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { syncAdvisories } from '../../server/intel/advisories'
import { purlTypeSql, vendorStatements, vexVersionSql } from '../../server/veille/csaf'
import { ECOSYSTEM_TO_PURL, purlType, vexVersion } from '#shared/veille'

const gz = (rows: unknown[]) => gzipSync(rows.map(r => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n')
const day = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10)

const A = 'https://a.exemple.test/csaf/white/2026/ea-2026-001.json'
const B = 'https://a.exemple.test/csaf/white/2026/ea-2026-002.json'
const C = 'https://b.exemple.test/csaf/2026/eb-1.json'
const doc = (url: string, id: string, rel: string, extra: Record<string, unknown> = {}) => ({
  url, ts: `${rel}T09:00:00Z`, src: 'https://a.exemple.test/.well-known/csaf/provider-metadata.json', id, title: `Avis ${id}`,
  pub: 'Éditeur A', ns: 'https://a.exemple.test', rel, cves: [], cpes: [], na: [], ...extra,
})

describe.skipIf(!DATABASE_URL)('veille 1.3.4 : avis CSAF et VEX des éditeurs (PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let operator: Client
  let viewer: Client
  let dir: string
  let stateFile: string
  let projectId: string
  let scanId: string
  const f: Record<string, string> = {}
  let tick = 0

  const q = async <T = Record<string, unknown>>(sql: string, params: unknown[] = []) => (await h.db.pool.query(sql, params)).rows as T[]
  async function state(feeds: string[]) {
    await writeFile(stateFile, JSON.stringify({
      modules: [], operations: [],
      feeds: feeds.map(id => ({ id, updated_at: '2026-12-12T06:00:00Z', checked_at: '2026-12-12T06:00:00Z', size_mb: 1, status: 'ok', error: null })),
    }))
  }
  async function exportFile(rows: unknown[]) {
    const file = join(dir, 'csaf.jsonl.gz')
    await writeFile(file, gz(rows))
    tick += 10
    const t = new Date(Date.UTC(2026, 11, 12, 6, 0, tick))
    await utimes(file, t, t)
  }
  const sync = () => syncAdvisories(h.db.pool, { modulesStateFile: stateFile, exportDir: dir, now: new Date('2026-12-12T07:00:00Z') })
  async function finding(values: Record<string, unknown>): Promise<string> {
    const row: Record<string, unknown> = { tool: 'osv-scanner', rule_id: 'r', category: 'sca', severity: 'high', title: 't', ...values }
    const cols = Object.keys(row)
    const r = await q<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, last_scan_id, ${cols.join(', ')})
       VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), $2, ${cols.map((_, i) => `$${i + 3}`).join(', ')}) RETURNING id`,
      [projectId, scanId, ...cols.map(c => (c === 'package' ? JSON.stringify(row[c]) : row[c]))])
    await q('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scanId, r[0]!.id])
    return r[0]!.id
  }

  const FIRST = [
    doc(A, 'EA-2026-001', day(-3), {
      cves: ['CVE-2026-1001', 'CVE-2026-1002'], cpes: ['editeur_a:serveur_web'],
      na: [
        { c: 'CVE-2026-1001', t: 'npm', ns: '@exemple', n: 'lib', v: '1.2.3', j: 'component_not_present' },
        { c: 'CVE-2026-1001', t: 'npm', ns: '@exemple', n: 'lib', v: '1.2.3', j: null },
        { c: 'CVE-2026-1001', t: 'rpm', ns: 'editeur', n: 'openssl', v: '3.0.7-27.el9', j: 'vulnerable_code_not_present' },
        { c: 'CVE-2026-1002', t: 'pypi', ns: null, n: 'Exemple-Lib', v: '2.0.0' },
        { c: 'CVE-2026-1003', t: 'golang', ns: 'git.exemple.test/acme', n: 'outil', v: 'v1.4.0' },
      ],
    }),
    doc(B, 'EA-2026-002', day(-10), { cves: ['CVE-2026-1001'], cpes: ['editeur_a:ancien'] }),
    doc(C, 'EB-1', day(-1), { pub: 'Éditeur B', ns: 'https://b.exemple.test', cves: ['CVE-2026-1201'] }),
    'pas du json',
    doc('http://a.exemple.test/x.json', 'X', day(-1)),
    doc('https://a.exemple.test/y.json', 'Y', day(-1), { na: [{ c: 'CVE-2026-1', t: 'npm', n: 'a/b', v: '1' }] }),
  ]

  beforeAll(async () => {
    h = await startHarness('veille-csaf')
    admin = await h.login('c-admin', 'admin')
    operator = await h.login('c-operator', 'operator')
    viewer = await h.login('c-viewer', 'viewer')
    dir = await mkdtemp(join(tmpdir(), 'scanoria-veille-csaf-'))
    stateFile = join(dir, 'state.json')
    projectId = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('editeurs', 'Éditeurs', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`))[0]!.id
    scanId = (await q<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at, finished_at, plan)
       VALUES ($1, 1, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done',
               gen_random_uuid(), now(), now(), '{"modules": [{"id": "osv-scanner"}]}') RETURNING id`, [projectId]))[0]!.id
    // Analyse d'une PR dont l'auteur est l'administrateur c-admin.
    await q(`UPDATE scans SET pull_request = '{"number": 7, "base_sha": "0123456789abcdef0123456789abcdef01234567", "author": "c-admin"}'::jsonb WHERE id = $1`, [scanId])
    await q(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'osv-scanner', '1.0.0', 'ok')`, [scanId])
    // npm avec portée, rpm vu par Trivy (nom seul, époque), rpm vu par un purl (espace de noms), mauvaise version, mauvais type.
    f.npm = await finding({ rule_id: 'CVE-2026-1001', vuln_ids: ['CVE-2026-1001'], package: { ecosystem: 'npm', name: '@exemple/lib', version: '1.2.3' } })
    f.trivy = await finding({ tool: 'trivy', category: 'container', rule_id: 'CVE-2026-1001', vuln_ids: ['cve-2026-1001'], package: { ecosystem: null, name: 'openssl', version: '1:3.0.7-27.el9' } })
    f.purl = await finding({ rule_id: 'CVE-2026-1001', vuln_ids: ['CVE-2026-1001'], package: { ecosystem: 'RPM', name: 'editeur/openssl', version: '3.0.7-27.el9' } })
    f.version = await finding({ rule_id: 'CVE-2026-1001', vuln_ids: ['CVE-2026-1001'], package: { ecosystem: 'npm', name: '@exemple/lib', version: '1.2.4' } })
    f.type = await finding({ rule_id: 'CVE-2026-1002', vuln_ids: ['CVE-2026-1002'], package: { ecosystem: 'npm', name: 'exemple-lib', version: '2.0.0' } })
    f.pypi = await finding({ rule_id: 'GHSA-xxxx-yyyy-zzzz', vuln_ids: ['GHSA-xxxx-yyyy-zzzz', 'CVE-2026-1002'], package: { ecosystem: 'PyPI', name: 'exemple-lib', version: '2.0.0' } })
    f.go = await finding({ rule_id: 'CVE-2026-1003', vuln_ids: ['CVE-2026-1003'], package: { ecosystem: 'Go', name: 'git.exemple.test/acme/outil', version: 'v1.4.0' } })
    f.mal = await finding({ rule_id: 'MAL-2026-9', vuln_ids: ['MAL-2026-9', 'CVE-2026-1001'], malicious: true, package: { ecosystem: 'npm', name: '@exemple/lib', version: '1.2.3' } })
  })

  afterAll(async () => {
    await h?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('export csaf : documents, déclarations dédupliquées, résumé par CVE', async () => {
    await state(['csaf'])
    await exportFile(FIRST)
    const out = await sync()
    expect(out.find(o => o.feed === 'csaf')).toMatchObject({ feed: 'csaf', action: 'imported', rows: 3, skipped: 3, changed: 3, cleared: 0 })
    expect(await q(`SELECT doc_id, publisher, cves, cpes FROM csaf_documents ORDER BY doc_id`)).toEqual([
      { doc_id: 'EA-2026-001', publisher: 'Éditeur A', cves: ['CVE-2026-1001', 'CVE-2026-1002'], cpes: ['editeur_a:serveur_web'] },
      { doc_id: 'EA-2026-002', publisher: 'Éditeur A', cves: ['CVE-2026-1001'], cpes: ['editeur_a:ancien'] },
      { doc_id: 'EB-1', publisher: 'Éditeur B', cves: ['CVE-2026-1201'], cpes: [] },
    ])
    expect(await q(`SELECT vuln_id, ptype, full_name, name, version, justification, purl FROM csaf_not_affected ORDER BY vuln_id, ptype`)).toEqual([
      { vuln_id: 'CVE-2026-1001', ptype: 'npm', full_name: '@exemple/lib', name: 'lib', version: '1.2.3', justification: 'component_not_present', purl: 'pkg:npm/@exemple/lib@1.2.3' },
      { vuln_id: 'CVE-2026-1001', ptype: 'rpm', full_name: 'editeur/openssl', name: 'openssl', version: '3.0.7-27.el9', justification: 'vulnerable_code_not_present', purl: 'pkg:rpm/editeur/openssl@3.0.7-27.el9' },
      { vuln_id: 'CVE-2026-1002', ptype: 'pypi', full_name: 'exemple-lib', name: 'exemple-lib', version: '2.0.0', justification: null, purl: 'pkg:pypi/Exemple-Lib@2.0.0' },
      { vuln_id: 'CVE-2026-1003', ptype: 'golang', full_name: 'git.exemple.test/acme/outil', name: 'outil', version: '1.4.0', justification: null, purl: 'pkg:golang/git.exemple.test/acme/outil@v1.4.0' },
    ])
    const intel = await q<{ vuln_id: string, csaf: { refs: { id: string }[], count: number, publishers: string[] } }>(
      `SELECT vuln_id, csaf FROM vuln_intel WHERE csaf IS NOT NULL ORDER BY vuln_id`)
    expect(intel.map(r => [r.vuln_id, r.csaf.count, r.csaf.refs.map(x => x.id), r.csaf.publishers])).toEqual([
      ['CVE-2026-1001', 2, ['EA-2026-001', 'EA-2026-002'], ['Éditeur A']],
      ['CVE-2026-1002', 1, ['EA-2026-001'], ['Éditeur A']],
      ['CVE-2026-1201', 1, ['EB-1'], ['Éditeur B']],
    ])
  })

  it('SQL et TypeScript s’accordent sur le type de purl et la version comparée', async () => {
    const ecosystems = [...Object.keys(ECOSYSTEM_TO_PURL), ' PyPI ', 'Maven', 'cargo', 'Un Écosystème', '', 'x'.repeat(40), 'constructor', '__proto__']
    const types = await q<{ t: string | null }>(`SELECT ${purlTypeSql('e')} AS t FROM unnest($1::text[]) WITH ORDINALITY AS u(e, i) ORDER BY i`, [ecosystems])
    expect(types.map(r => r.t)).toEqual(ecosystems.map(e => purlType(e)))
    const versions = ['1:3.0.7-27.el9', 'v1.4.0', 'vendor-1', ' 2.0.0 ', '10:v2', 'v', '1.0\t', '\n2.1']
    const out = await q<{ v: string }>(`SELECT ${vexVersionSql('v')} AS v FROM unnest($1::text[]) WITH ORDINALITY AS u(v, i) ORDER BY i`, [versions])
    expect(out.map(r => r.v)).toEqual(versions.map(v => vexVersion(v)))
  })

  it('déclarations rapprochées : type, nom (espace de noms ou nom seul de système), version sans époque', async () => {
    const ids = async (id: string) => (await vendorStatements(h.db.pool, id)).map(s => `${s.vuln_id} ${s.purl} ${s.requested}`)
    expect(await ids(f.npm!)).toEqual(['CVE-2026-1001 pkg:npm/@exemple/lib@1.2.3 false'])
    expect(await ids(f.trivy!)).toEqual(['CVE-2026-1001 pkg:rpm/editeur/openssl@3.0.7-27.el9 false'])
    expect(await ids(f.purl!)).toEqual(['CVE-2026-1001 pkg:rpm/editeur/openssl@3.0.7-27.el9 false'])
    expect(await ids(f.version!)).toEqual([])
    expect(await ids(f.type!)).toEqual([])
    expect(await ids(f.pypi!)).toEqual(['CVE-2026-1002 pkg:pypi/Exemple-Lib@2.0.0 false'])
    expect(await ids(f.go!)).toEqual(['CVE-2026-1003 pkg:golang/git.exemple.test/acme/outil@v1.4.0 false'])
  })

  it('fiche « menace réelle » : avis CSAF par CVE et déclarations de l’éditeur', async () => {
    const r = await h.call(`/api/findings/${f.npm}/threat`, { client: viewer })
    expect(r.status).toBe(200)
    expect(r.data.vulns[0]).toMatchObject({ vuln_id: 'CVE-2026-1001', csaf: { count: 2, publishers: ['Éditeur A'] } })
    expect(r.data.vulns[0].csaf.refs[0]).toEqual({ publisher: 'Éditeur A', id: 'EA-2026-001', url: A })
    expect(r.data.vendor_statements).toEqual([{
      vuln_id: 'CVE-2026-1001', publisher: 'Éditeur A', doc_id: 'EA-2026-001', title: 'Avis EA-2026-001', url: A, released_on: day(-3),
      purl: 'pkg:npm/@exemple/lib@1.2.3', justification: 'component_not_present', requested: false,
    }])
    expect(r.data.vendor_truncated).toBe(false)
    expect(r.data.sources.map((s: { id: string }) => s.id).slice(-1)).toEqual(['csaf'])
  })

  it('demande d’exception d’après l’éditeur : operator, une seule, jamais pour MAL-, approuvée par un administrateur', async () => {
    const body = { vuln_id: 'CVE-2026-1001', url: A }
    expect((await h.call(`/api/findings/${f.npm}/vendor-vex`, { method: 'POST', client: viewer, json: body })).status).toBe(403)
    expect((await h.call(`/api/findings/${f.npm}/vendor-vex`, { method: 'POST', client: operator, json: { ...body, url: B } })).status).toBe(404)
    expect((await h.call(`/api/findings/${f.version}/vendor-vex`, { method: 'POST', client: operator, json: body })).status).toBe(404)
    expect((await h.call(`/api/findings/${f.npm}/vendor-vex`, { method: 'POST', client: operator, json: { ...body, url: 'http://x' } })).status).toBe(400)
    expect((await h.call('/api/findings/pas-un-id/vendor-vex', { method: 'POST', client: operator, json: body })).status).toBe(404)
    const created = await h.call(`/api/findings/${f.npm}/vendor-vex`, { method: 'POST', client: operator, json: body })
    expect(created.status).toBe(201)
    expect(created.data).toMatchObject({
      kind: 'vuln', target: { vuln_id: 'CVE-2026-1001', package: '@exemple/lib' }, status: 'requested', requested_via: 'tool-import',
      requester_is_human: true, vex_status: 'not_affected',
    })
    expect(created.data.reason).toContain('[component_not_present] Déclaration « non affecté » de l’éditeur Éditeur A (EA-2026-001)')
    expect(created.data.reason).toContain(A)
    expect(created.data.expires_on).toBe(day(90))
    // J15 : l'auteur de la PR analysée est noté, il ne pourra pas approuver.
    expect(created.data.commit_authors).toEqual(['c-admin'])
    expect((await h.call(`/api/findings/${f.npm}/vendor-vex`, { method: 'POST', client: operator, json: body })).status).toBe(409)
    expect((await vendorStatements(h.db.pool, f.npm!))[0]!.requested).toBe(true)
    const audit = await q<{ action: string, actor_username: string }>(
      `SELECT action, actor_username FROM audit_log WHERE action = 'exception.request' AND target_id = $1`, [created.data.id])
    expect(audit).toEqual([{ action: 'exception.request', actor_username: 'c-operator' }])
    // Le demandeur ne décide pas ; un administrateur approuve (circuit F5).
    expect((await h.call(`/api/exceptions/${created.data.id}/decision`, { method: 'POST', client: operator, json: { decision: 'approved', reason: 'Déclaration de l’éditeur vérifiée' } })).status).toBe(403)
    const self = await h.call(`/api/exceptions/${created.data.id}/decision`, { method: 'POST', client: admin, json: { decision: 'approved', reason: 'Déclaration de l’éditeur vérifiée' } })
    expect([self.status, self.data?.data?.code ?? self.data?.code]).toEqual([403, 'E_DECIDER_NOT_ALLOWED'])
    const other = await h.login('c-admin2', 'admin')
    const decided = await h.call(`/api/exceptions/${created.data.id}/decision`, { method: 'POST', client: other, json: { decision: 'approved', reason: 'Déclaration de l’éditeur vérifiée' } })
    expect(decided.status).toBe(200)
    expect(decided.data.status).toBe('approved')
  })

  it('MAL- : aucune déclaration d’éditeur rapprochée d’un paquet malveillant (H4)', async () => {
    expect(await vendorStatements(h.db.pool, f.mal!)).toEqual([])
    const r = await h.call(`/api/findings/${f.mal}/vendor-vex`, { method: 'POST', client: operator, json: { vuln_id: 'CVE-2026-1001', url: A } })
    expect(r.status).toBe(404)
    expect((await h.call(`/api/findings/${f.mal}/threat`, { client: viewer })).data.vendor_statements).toEqual([])
  })

  it('Veille : avis des éditeurs, résultats déclarés non affectés, recherche par document ou éditeur', async () => {
    await q(`UPDATE exceptions SET revoked_at = now() WHERE kind = 'vuln'`)
    const r = await h.call('/api/veille?days=30', { client: viewer })
    expect(r.status).toBe(200)
    const a = r.data.items.find((x: { key: string }) => x.key === 'CVE-2026-1001')
    expect(a.csaf).toEqual([{ publisher: 'Éditeur A', id: 'EA-2026-001', url: A }, { publisher: 'Éditeur A', id: 'EA-2026-002', url: B }])
    // npm, trivy (nom seul, époque), purl ; ni la mauvaise version ni le paquet malveillant.
    expect(a.vendor_not_affected).toBe(3)
    const s = await h.call('/api/veille?q=EA-2026-002', { client: viewer })
    expect(s.data.items.map((x: { key: string }) => x.key)).toEqual(['CVE-2026-1001'])
    const p = await h.call(`/api/veille?q=${encodeURIComponent('Éditeur A')}`, { client: viewer })
    expect(p.data.items.map((x: { key: string }) => x.key).sort((a: string, b: string) => a.localeCompare(b))).toEqual(['CVE-2026-1001', 'CVE-2026-1002'])
  })

  it('produits déclarés : avis CSAF qui citent le CPE éditeur:produit', async () => {
    await q(`INSERT INTO declared_products (project_id, vendor, product, version, label, created_by)
             VALUES ($1, 'editeur_a', 'serveur_web', '2.4.1', 'Serveur web', (SELECT id FROM users WHERE username = 'c-operator'))`, [projectId])
    const r = await h.call(`/api/veille/products?project_id=${projectId}`, { client: viewer })
    expect(r.status).toBe(200)
    expect(r.data.items[0].csaf).toEqual([{ url: A, publisher: 'Éditeur A', doc_id: 'EA-2026-001', title: 'Avis EA-2026-001', released_on: day(-3) }])
  })

  it('export suivant : seuls les documents changés sont réécrits, les absents retirés, un document refusé gardé', async () => {
    const refused = { ...(FIRST[0] as Record<string, unknown>), title: 'Titre\u0001 refusé', ts: `${day(0)}T08:00:00Z` }
    await exportFile([refused, doc(B, 'EA-2026-002', day(-10), { cves: ['CVE-2026-1001'], title: 'Avis révisé', ts: `${day(-1)}T08:00:00Z` })])
    const out = await sync()
    expect(out.find(o => o.feed === 'csaf')).toMatchObject({ action: 'imported', rows: 1, skipped: 1, changed: 1, cleared: 1 })
    expect(await q(`SELECT doc_id, title FROM csaf_documents ORDER BY doc_id`)).toEqual([
      { doc_id: 'EA-2026-001', title: 'Avis EA-2026-001' }, { doc_id: 'EA-2026-002', title: 'Avis révisé' },
    ])
    expect(await q(`SELECT count(*)::int AS n FROM vuln_intel WHERE vuln_id = 'CVE-2026-1201' AND csaf IS NOT NULL`)).toEqual([{ n: 0 }])
    expect(await q(`SELECT count(*)::int AS n FROM csaf_not_affected`)).toEqual([{ n: 4 }])
  })

  it('feed désinstallé : documents et résumés effacés', async () => {
    await rm(join(dir, 'csaf.jsonl.gz'))
    await state([])
    expect((await sync()).find(o => o.feed === 'csaf')).toEqual({ feed: 'csaf', action: 'cleared', cleared: 2 })
    expect(await q(`SELECT count(*)::int AS n FROM vuln_intel WHERE csaf IS NOT NULL`)).toEqual([{ n: 0 }])
    expect(await q(`SELECT count(*)::int AS n FROM csaf_not_affected`)).toEqual([{ n: 0 }])
    expect((await h.call(`/api/findings/${f.npm}/threat`, { client: viewer })).data.vendor_statements).toEqual([])
  })
})
