// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.1 (W2, W4, W7, W14, docs/VEILLE.md) contre un vrai PostgreSQL 16 : import
// des exports cvelist, euvd, exploitdb, metasploit-meta et nuclei-cves dans
// vuln_intel ; lignes invalides ignorées ; export presque vide refusé ; valeurs
// absentes du nouvel export effacées sans toucher à l'EPSS ; source
// désinstallée effacée ; maturité, exploitation et indice de menace par alias
// dans les Résultats, identiques en SQL et en TypeScript ; règles de gate vides
// par défaut puis bloquantes ; fiche « menace réelle » et son API.

import { mkdtemp, rm, utimes, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { applyWatchExport, syncWatch, watchStatus, WatchImportError } from '../../server/intel/watch'
import { listFindings } from '../../server/findings/triage'
import { evaluateGate } from '../../server/gates/evaluate'
import { findingThreat } from '../../server/findings/threat'
import threatRoute from '../../server/api/findings/[id]/threat.get'
import { threatIndex } from '#shared/threat'

const lines = (rows: unknown[]) => gzipSync(rows.map(r => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n')
const FEEDS = ['cvelist', 'euvd', 'exploitdb', 'metasploit-meta', 'nuclei-cves']

describe.skipIf(!DATABASE_URL)('maturité d’exploitation et indice de menace (PostgreSQL réel)', () => {
  let db: TestDatabase
  let dir: string
  let stateFile: string
  let projectId: string
  let scanId: string
  let gateId: string
  let server: Server
  let base: string
  const ids = {} as Record<'exploited' | 'weaponized' | 'poc' | 'unknown' | 'sast', string>
  let tick = 0

  async function state(feeds: string[], available = true) {
    await writeFile(stateFile, available
      ? JSON.stringify({
          modules: [], operations: [],
          feeds: feeds.map(id => ({ id, updated_at: '2026-12-12T06:00:00Z', checked_at: '2026-12-12T06:00:00Z', size_mb: 1, status: 'ok', error: null })),
        })
      : 'pas du json')
  }
  async function exportFile(feed: string, rows: unknown[]) {
    const file = join(dir, `${feed}.jsonl.gz`)
    await writeFile(file, lines(rows))
    tick += 10
    const t = new Date(Date.UTC(2026, 11, 12, 6, 0, tick))
    await utimes(file, t, t)
  }
  const sync = () => syncWatch(db.pool, { modulesStateFile: stateFile, exportDir: dir, now: new Date('2026-12-12T07:00:00Z') })
  const intel = async (id: string) => (await db.pool.query(
    'SELECT vuln_id, epss, cvelist, euvd, exploitdb, metasploit, nuclei FROM vuln_intel WHERE vuln_id = $1', [id])).rows[0]
  const setRules = (rules: Record<string, unknown>) => db.pool.query('UPDATE gates SET rules = rules || $2::jsonb WHERE id = $1', [gateId, JSON.stringify(rules)])

  async function finding(values: Record<string, unknown>): Promise<string> {
    const row: Record<string, unknown> = { tool: 'osv-scanner', rule_id: 'r', category: 'sca', severity: 'low', title: 't', ...values }
    const cols = Object.keys(row)
    const r = await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, last_scan_id, ${cols.join(', ')})
       VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), $2, ${cols.map((_, i) => `$${i + 3}`).join(', ')}) RETURNING id`,
      [projectId, scanId, ...cols.map(c => row[c])],
    )
    await db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scanId, r.rows[0]!.id])
    return r.rows[0]!.id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url }))
    dir = await mkdtemp(join(tmpdir(), 'scanoria-menace-'))
    stateFile = join(dir, 'state.json')
    gateId = (await db.pool.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('menace', 'Menace', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), $1) RETURNING id`, [gateId],
    )).rows[0]!.id
    scanId = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at, plan)
       VALUES ($1, 1, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), $2, 'ingesting', gen_random_uuid(), now(),
               '{"modules": [{"id": "osv-scanner"}]}') RETURNING id`, [projectId, gateId],
    )).rows[0]!.id
    await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'osv-scanner', '1.0.0', 'ok')`, [scanId])
    // KEV et EPSS désactivés : seules les règles de la 1.3.1 sont observées.
    await setRules({ kev_blocks: false, epss_block_from: null, vuln_block_from: 'critical', sast_block_from: null })
    const pkg = (name: string) => JSON.stringify({ ecosystem: 'npm', name, version: '1.0.0', fixed: [] })
    ids.exploited = await finding({ vuln_ids: ['GHSA-aaaa-bbbb-cccc', 'CVE-2026-0101'], package: pkg('euvd-lib') })
    ids.weaponized = await finding({ vuln_ids: ['CVE-2026-0102'], package: pkg('msf-lib'), severity: 'medium' })
    ids.poc = await finding({ vuln_ids: ['CVE-2026-0103'], package: pkg('edb-lib'), severity: 'medium' })
    ids.unknown = await finding({ vuln_ids: ['CVE-2026-0104'], package: pkg('calm-lib') })
    ids.sast = await finding({ category: 'sast', tool: 'semgrep', severity: 'high', path: 'a.py' })
    // EPSS déjà connu (H3), et chemin critique P1 du résultat « outillé ».
    await db.pool.query(`INSERT INTO vuln_intel (vuln_id, epss, epss_percentile) VALUES ('CVE-2026-0102', 0.5, 0.99), ('CVE-2026-0104', 0.0166667, 0.2)`)
    await db.pool.query(`INSERT INTO critical_runs (scan_id, project_id, counts, coverage) VALUES ($1, $2, '{}', '{}')`, [scanId, projectId])
    await db.pool.query(`INSERT INTO finding_criticality (finding_id, scan_id, score, zones) VALUES ($1, $2, 2, '{Z1}')`, [ids.weaponized, scanId])

    const app = createApp()
    app.use(defineEventHandler((event) => {
      const who = getHeader(event, 'x-test-user')
      if (who) event.context.auth = { user: { id: 1, username: who, displayName: null, role: 'viewer', locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/findings/:id/threat', threatRoute)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    await db?.drop()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('sans export : rien à importer, sources jamais importées', async () => {
    await state([])
    expect((await sync()).map(o => o.action)).toEqual(FEEDS.map(() => 'absent'))
    expect((await watchStatus(db.pool)).map(s => [s.id, s.imported_at])).toEqual(FEEDS.map(f => [f, null]))
    // Sans source d'exploits importée : maturité inconnue, jamais 0 ; l'indice ne compte que l'EPSS.
    const t = await findingThreat(db.pool, ids.unknown)
    expect(t).toMatchObject({ maturity: null, exploited: false, threat: { score: 1, factors: [{ code: 'epss', points: 1 }] }, truncated: false })
    expect((await listFindings(db.pool, { limit: 50, offset: 0 })).items.find(i => i.id === ids.unknown)).toMatchObject({ maturity: null, threat: 1 })
  })

  it('import des cinq sources, lignes invalides ignorées', async () => {
    await state(FEEDS)
    await exportFile('cvelist', [
      { vuln_id: 'CVE-2026-0101', state: 'published', cvss: 9.8, cvss_version: '3.1', cvss_by: 'cna', cwe: ['CWE-502'] },
      { vuln_id: 'CVE-2026-0103', state: 'published', cvss: 6, cvss_version: '4.0', cvss_by: 'adp', ssvc_exploitation: 'none', ssvc_automatable: 'yes', ssvc_impact: 'total', published: '2026-12-01' },
      { vuln_id: 'CVE-2026-0105', state: 'rejected' },
      { vuln_id: 'CVE-2026-0106', state: 'inventé' },
      { vuln_id: 'CVE-2026-0107', state: 'published', cvss: 11 },
      'pas du json',
    ])
    await exportFile('euvd', [{ vuln_id: 'CVE-2026-0101', euvd_id: 'EUVD-2026-1001', euvd_exploited: true, euvd_exploited_added: '2026-12-10', euvd_sources: ['eukev_kev'] }])
    await exportFile('exploitdb', [
      { vuln_id: 'CVE-2026-0103', edb: 2, edb_verified: 1, edb_ids: [50001, 50002], edb_types: ['webapps'], edb_first: '2026-12-02' },
      { vuln_id: 'CVE-2026-0108', edb: 0, edb_verified: 0, edb_ids: [], edb_types: [] },
    ])
    await exportFile('metasploit-meta', [{ vuln_id: 'CVE-2026-0102', msf_exploit: 1, msf_other: 1, msf_rank: 600, msf_modules: ['exploit/multi/http/exemple_rce'] }])
    await exportFile('nuclei-cves', [
      { vuln_id: 'CVE-2026-0102', nuclei: 1, nuclei_templates: ['http/cves/2026/CVE-2026-0102.yaml'] },
      { vuln_id: 'CVE-2026-0109', nuclei: 1, nuclei_templates: ['../../etc/passwd.yaml'] },
    ])
    const out = await sync()
    expect(out.map(o => o.action)).toEqual(FEEDS.map(() => 'imported'))
    expect(out[0]).toMatchObject({ feed: 'cvelist', rows: 3, skipped: 3, changed: 3, cleared: 0 })
    expect(out[2]).toMatchObject({ feed: 'exploitdb', rows: 1, skipped: 1 })
    expect(out[4]).toMatchObject({ feed: 'nuclei-cves', rows: 1, skipped: 1 })
    expect((await intel('CVE-2026-0105')).cvelist).toEqual({ state: 'rejected' })
    expect(await intel('CVE-2026-0109')).toBeUndefined()
    const msf = await intel('CVE-2026-0102')
    expect(msf).toMatchObject({ metasploit: { msf_exploit: 1, msf_rank: 600 }, nuclei: { nuclei: 1 }, cvelist: null })
    expect(msf.epss).toBeCloseTo(0.5, 5)
    expect((await watchStatus(db.pool))[0]).toMatchObject({ id: 'cvelist', rows: 3, imported_at: '2026-12-12T07:00:00.000Z', source_updated_at: '2026-12-12T06:00:00Z' })
    // Même fichier : rien relu.
    expect((await sync()).map(o => o.action)).toEqual(FEEDS.map(() => 'unchanged'))
  })

  it('Résultats : maturité, exploitation et indice de menace par alias ; SQL identique au calcul TypeScript', async () => {
    const all = await listFindings(db.pool, { limit: 50, offset: 0 })
    const by = Object.fromEntries(all.items.map(i => [i.id, i]))
    expect(by[ids.exploited]).toMatchObject({ maturity: 3, exploited: true, kev: false, threat: 45 })
    expect(by[ids.weaponized]).toMatchObject({ maturity: 2, exploited: false, threat: 30 + 15 + 10 })
    expect(by[ids.poc]).toMatchObject({ maturity: 1, exploited: false, threat: 15 + 10 + 5 })
    expect(by[ids.unknown]).toMatchObject({ maturity: 0, threat: 1 })
    expect(by[ids.sast]).toMatchObject({ threat: null })
    // CVE rejetée par le programme CVE : maturité et indice inconnus.
    const rejected = await finding({ vuln_ids: ['CVE-2026-0105'], package: JSON.stringify({ ecosystem: 'npm', name: 'rejected-lib', version: '1.0.0', fixed: [] }) })
    expect(await findingThreat(db.pool, rejected)).toMatchObject({ maturity: null, threat: null })
    await db.pool.query('DELETE FROM findings WHERE id = $1', [rejected])
    for (const id of [ids.exploited, ids.weaponized, ids.poc, ids.unknown]) {
      const t = await findingThreat(db.pool, id!)
      expect(t!.threat!.score).toBe(by[id!]!.threat)
    }
    const t = await findingThreat(db.pool, ids.weaponized)
    expect(t!.threat).toEqual(threatIndex({ maturity: 2, epss: 0.5, criticality: 2 }))
    expect(t!.threat!.factors.map(f => f.code)).toEqual(['weaponized', 'epss', 'critical-path'])
    // Tri : l'exploitée passe devant (comme le KEV), la vulnérabilité outillée devant le SAST high.
    const order = all.items.map(i => i.id)
    expect(order[0]).toBe(ids.exploited)
    expect(order.indexOf(ids.weaponized)).toBeLessThan(order.indexOf(ids.sast))
  })

  it('quality gate : règles vides par défaut sans effet, puis maturité et menace bloquantes', async () => {
    const off = await evaluateGate(db.pool, scanId)
    expect(off.reasons.some(r => r.code === 'exploit-maturity' || r.code === 'threat')).toBe(false)
    await setRules({ exploit_maturity_block_from: 3, threat_block_from: 50 })
    const on = await evaluateGate(db.pool, scanId)
    expect(on.verdict).toBe('failed')
    expect(on.reasons.filter(r => r.blocking).map(r => [r.code, r.finding_ids])).toEqual([
      ['exploit-maturity', [ids.exploited]], ['threat', [ids.weaponized]],
    ])
    await setRules({ exploit_maturity_block_from: null, threat_block_from: null })
  })

  it('fiche « menace réelle » : sources par identifiant, sources consultées ; API (viewer, 404)', async () => {
    const t = (await findingThreat(db.pool, ids.exploited))!
    expect(t.vulns.map(v => v.vuln_id)).toEqual(['CVE-2026-0101'])
    expect(t.vulns[0]).toMatchObject({ euvd: { euvd_id: 'EUVD-2026-1001', euvd_exploited: true }, cvelist: { cvss: 9.8, cwe: ['CWE-502'] } })
    expect(t.sources.map(s => s.id)).toEqual(['epss', 'kev', ...FEEDS, 'cert-fr', 'nvd-cpe', 'csaf'])
    expect(await findingThreat(db.pool, '00000000-0000-4000-8000-000000000999')).toBeNull()
    const sast = (await findingThreat(db.pool, ids.sast))!
    expect(sast).toMatchObject({ maturity: null, threat: null, vulns: [] })
    // Plus de 20 identifiants : les premiers seulement détaillés, signalé.
    const many = await finding({ vuln_ids: Array.from({ length: 25 }, (_, i) => `CVE-2026-${String(2000 + i)}`) })
    expect(await findingThreat(db.pool, many)).toMatchObject({ truncated: true, vulns: [] })
    await db.pool.query('DELETE FROM findings WHERE id = $1', [many])

    const ok = await fetch(`${base}/api/findings/${ids.poc}/threat`, { headers: { 'x-test-user': 'lecteur' } })
    expect(ok.status).toBe(200)
    expect(await ok.json()).toMatchObject({ maturity: 1, threat: { score: 30 } })
    expect((await fetch(`${base}/api/findings/${ids.poc}/threat`)).status).toBe(401)
    expect((await fetch(`${base}/api/findings/pas-un-uuid/threat`, { headers: { 'x-test-user': 'lecteur' } })).status).toBe(404)
    expect((await fetch(`${base}/api/findings/00000000-0000-4000-8000-000000000999/threat`, { headers: { 'x-test-user': 'lecteur' } })).status).toBe(404)
  })

  it('identifiant répété dans l’export : la dernière ligne gagne, sans erreur', async () => {
    await exportFile('nuclei-cves', [
      { vuln_id: 'CVE-2026-0102', nuclei: 1, nuclei_templates: ['http/cves/2026/CVE-2026-0102.yaml'] },
      { vuln_id: 'CVE-2026-0102', nuclei: 2, nuclei_templates: ['http/cves/2026/CVE-2026-0102.yaml', 'network/cves/2026/CVE-2026-0102.yaml'] },
    ])
    expect((await sync())[4]).toMatchObject({ feed: 'nuclei-cves', action: 'imported', rows: 2, changed: 1 })
    expect((await intel('CVE-2026-0102')).nuclei).toMatchObject({ nuclei: 2 })
  })

  it('export presque vide refusé, valeurs gardées ; échec mémorisé', async () => {
    await exportFile('metasploit-meta', ['x', 'y', { vuln_id: 'CVE-2026-0102', msf_exploit: 2, msf_other: 0, msf_modules: [] }])
    const out = await sync()
    expect(out[3]).toEqual({ feed: 'metasploit-meta', action: 'error', error: 'mostly-invalid' })
    expect((await intel('CVE-2026-0102')).metasploit).toMatchObject({ msf_exploit: 1 })
    expect((await sync())[3]).toEqual({ feed: 'metasploit-meta', action: 'error', error: 'mostly-invalid' })
    await expect(applyWatchExport(db.pool, 'metasploit-meta', join(dir, 'metasploit-meta.jsonl.gz'))).rejects.toBeInstanceOf(WatchImportError)
  })

  it('nouvel export : valeur absente effacée, ligne sans donnée supprimée, EPSS gardé', async () => {
    await exportFile('nuclei-cves', [{ vuln_id: 'CVE-2026-0110', nuclei: 1, nuclei_templates: ['http/cves/2026/CVE-2026-0110.yaml'] }])
    await exportFile('cvelist', [{ vuln_id: 'CVE-2026-0103', state: 'published', cvss: 6, cvss_version: '4.0' }])
    const out = await sync()
    expect(out[4]).toMatchObject({ feed: 'nuclei-cves', action: 'imported', changed: 1, cleared: 1 })
    expect(out[0]).toMatchObject({ feed: 'cvelist', action: 'imported', changed: 1, cleared: 2 })
    // CVE-2026-0105 n'avait que l'enregistrement CVE : ligne supprimée ; 0102 garde l'EPSS et Metasploit.
    expect(await intel('CVE-2026-0105')).toBeUndefined()
    expect(await intel('CVE-2026-0102')).toMatchObject({ nuclei: null, metasploit: { msf_exploit: 1 } })
    expect((await intel('CVE-2026-0103')).cvelist).toEqual({ state: 'published', cvss: 6, cvss_version: '4.0' })
    const poc = (await listFindings(db.pool, { limit: 50, offset: 0 })).items.find(i => i.id === ids.poc)
    expect(poc).toMatchObject({ maturity: 1, threat: 15 })
  })

  it('source désinstallée : valeurs effacées ; état illisible : rien effacé', async () => {
    await rm(join(dir, 'euvd.jsonl.gz'))
    await state(FEEDS, false)
    expect((await sync())[1]).toEqual({ feed: 'euvd', action: 'absent' })
    expect((await intel('CVE-2026-0101')).euvd).not.toBeNull()
    await state(FEEDS.filter(f => f !== 'euvd'))
    expect((await sync())[1]).toMatchObject({ feed: 'euvd', action: 'cleared', cleared: 1 })
    // Plus aucune source ne la connaît (l'enregistrement CVE a quitté l'export précédent) : ligne supprimée.
    expect(await intel('CVE-2026-0101')).toBeUndefined()
    expect((await watchStatus(db.pool))[1]).toMatchObject({ id: 'euvd', imported_at: null })
    const ex = (await listFindings(db.pool, { limit: 50, offset: 0 })).items.find(i => i.id === ids.exploited)
    expect(ex).toMatchObject({ maturity: null, exploited: false, threat: null })
  })

  it('sources d’exploits désinstallées : maturité redevenue inconnue', async () => {
    await state(['cvelist'])
    for (const f of ['exploitdb', 'metasploit-meta', 'nuclei-cves']) await rm(join(dir, `${f}.jsonl.gz`))
    const out = await sync()
    expect(out.filter(o => o.action === 'cleared').map(o => o.feed)).toEqual(['exploitdb', 'metasploit-meta', 'nuclei-cves'])
    const all = (await listFindings(db.pool, { limit: 50, offset: 0 })).items
    expect(all.find(i => i.id === ids.poc)).toMatchObject({ maturity: null, threat: null })
    expect(all.find(i => i.id === ids.weaponized)).toMatchObject({ maturity: null, threat: 15 + 10 })
  })
})
