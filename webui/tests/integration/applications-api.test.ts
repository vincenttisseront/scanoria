// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Applications en ligne (1.6.0, T1) contre un vrai PostgreSQL 16 : accès de
// chaque module enregistré à l'ingestion, même quand le test est refusé ;
// résultats pris au dernier test qui a atteint l'application, jamais « 0 » sans
// un tel test ; cible retirée absente ; connexion exigée.

import { randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { finalizeScanFindings, ingestModuleOutputs } from '../../server/findings/ingest'
import { latestVerdict } from '../../server/gates/badge'
import { lastVerdicts } from '../../server/dashboard/health'
import type { OnlineApplication, OnlineScan } from '../../shared/online'

describe.skipIf(!DATABASE_URL)('applications en ligne (PostgreSQL réel)', () => {
  let h: Harness
  let viewer: Client
  let dir: string
  let project: string
  const target: Record<string, string> = {}
  const q = (sql: string, p: unknown[] = []) => h.db.pool.query(sql, p)

  async function addTarget(name: string, extra = '') {
    target[name] = (await q(`INSERT INTO dast_targets (name, url, owner, attestation, attested_by, project_id, addresses, state)
      VALUES ($1, 'https://' || $1 || '.exemple.test/', 'Équipe', 'Autorisé par le propriétaire.', (SELECT min(id) FROM users), $2, '{192.0.2.10}'::inet[], 'active') RETURNING id::text`, [name, project])).rows[0].id as string
    if (extra) await q(`UPDATE dast_targets SET ${extra} WHERE id = $1`, [target[name]])
  }
  let number = 0
  async function scan(name: string | null, hoursAgo: number, status = 'done'): Promise<string> {
    return (await q(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, queued_at, finished_at, verdict, dast_target_id, dast_mode)
      VALUES ($1, $2, 'dast', 50, 'main', (SELECT id FROM profiles WHERE slug = 'dast'), (SELECT id FROM gates WHERE slug = 'defaut'), $3,
              now() - make_interval(hours => $4), CASE WHEN $3 IN ('done', 'error') THEN now() - make_interval(hours => $4) END,
              CASE WHEN $3 = 'done' THEN 'passed' END, $5::uuid, CASE WHEN $5::uuid IS NOT NULL THEN 'passive' END) RETURNING id::text`,
    [project, ++number, status, hoursAgo, name ? target[name] : null])).rows[0].id as string
  }
  /** Un module DAST a rendu sa sortie : ingestion réelle, puis état du module comme le fait le worker. */
  async function output(scanId: string, moduleId: string, access: unknown, severities: string[] = []) {
    const blocked = ['blocked', 'degraded', 'unreachable'].includes((access as { state?: string } | null)?.state ?? '')
    const rules = severities.map((s, i) => ({ id: `${moduleId}/r${i}`, properties: { severity: s } }))
    await writeFile(join(dir, 'out.sarif'), JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: moduleId, rules } }, invocations: [{ executionSuccessful: !blocked }],
        results: rules.map((r, i) => ({ ruleId: r.id, message: { text: `constat ${i}` }, properties: { url: `https://portail.exemple.test/p${i}` }, partialFingerprints: { 'scanoriaDast/v1': randomBytes(16).toString('hex') } })),
        properties: { scanoria: { wrapper: '1.1.0', truncated: false, ...(access ? { access } : {}) } },
      }],
    }))
    await q(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1.0.0', 'running')`, [scanId, moduleId])
    const res = await ingestModuleOutputs(h.db.pool, { scanId, moduleId, resultDir: dir, outputs: { sarif: 'out.sarif' }, categories: ['dast'] })
    await q(`UPDATE scan_modules SET status = $3 WHERE scan_id = $1 AND module_id = $2`, [scanId, moduleId, res.errors.length ? 'invalid-output' : 'ok'])
    return res
  }
  const list = async () => new Map(((await h.call('/api/applications', { client: viewer })).data.items as OnlineApplication[]).map(a => [a.name, a]))

  beforeAll(async () => {
    h = await startHarness('applications')
    viewer = await h.login('app-viewer', 'viewer')
    dir = await mkdtemp(join(tmpdir(), 'scanoria-applications-'))
    project = (await q(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('portail', 'Portail', 'archive',
      (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`)).rows[0].id as string
    await addTarget('portail')
    await addTarget('bloquee')
    await addTarget('neuve')
    await addTarget('ancienne', `state = 'removed'`)
    await addTarget('suspendue', `state = 'suspended'`)
    await addTarget('resolution', `addresses = '{}'`)
    await addTarget('finie', `kind = 'ephemeral', expires_at = now() - interval '1 hour'`)
  }, 60_000)
  afterAll(async () => {
    await h?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('jamais testée : aucun état, résultats inconnus et non nuls ; cible retirée absente', async () => {
    const apps = await list()
    expect([...apps.keys()].sort((a, b) => a.localeCompare(b))).toEqual(['bloquee', 'finie', 'neuve', 'portail', 'resolution', 'suspendue'])
    expect(apps.get('neuve')).toMatchObject({ last_scan: null, running: false, findings: null, findings_scan_id: null, project_name: 'Portail', state: 'active' })
    expect(['finie', 'suspendue', 'resolution'].map(n => apps.get(n)?.state)).toEqual(['expired', 'suspended', 'pending'])
  })

  it('test bloqué : raison enregistrée, module en erreur, résultats toujours inconnus', async () => {
    const s = await scan('bloquee', 1)
    const res = await output(s, 'nuclei', { state: 'blocked', reason: 'challenge', pace: 'production', rate: 15, probes: 3, refused: 3, tested: 0, planned: 500 })
    expect(res.errors).toEqual([expect.objectContaining({ code: 'target-blocked', detail: 'challenge' })])
    const app = (await list()).get('bloquee')!
    expect(app).toMatchObject({ findings: null, last_scan: { access: 'blocked', modules: [{ module_id: 'nuclei', state: 'blocked', reason: 'challenge', tested: 0, planned: 500 }] } })
  })

  it('résultats du dernier test qui a atteint l\'application, même si le suivant est bloqué', async () => {
    const good = await scan('portail', 10)
    await output(good, 'zap', { state: 'reached', pace: 'production', rate: 25 }, ['high', 'medium', 'medium'])
    await q(`UPDATE findings SET status = 'false-positive' WHERE id IN (SELECT finding_id FROM scan_findings WHERE scan_id = $1) AND title LIKE '%0%'`, [good])
    const bad = await scan('portail', 2)
    await output(bad, 'zap', { state: 'degraded', reason: 'slow' })
    await output(bad, 'nuclei', { state: 'reached' })
    await q(`UPDATE scan_modules SET status = 'error' WHERE scan_id = $1 AND module_id = 'nuclei'`, [bad])
    await scan('portail', 0, 'running')
    const app = (await list()).get('portail')!
    expect(app.running).toBe(true)
    // Pire accès des modules, et un module atteint mais en erreur ne rend pas le test concluant.
    expect(app.last_scan).toMatchObject({ id: bad, access: 'degraded' })
    expect(app).toMatchObject({ findings_scan_id: good, findings_partial: false })
    const n = app.findings!
    expect(n.critical + n.high + n.medium + n.low + n.info).toBeGreaterThanOrEqual(2)
    expect(n.medium).toBe(2)
  })

  it('détail : historique du plus récent au plus ancien ; inconnu ou retiré : 404', async () => {
    const r = await h.call(`/api/applications/${target.portail}`, { client: viewer })
    const scans = r.data.scans as OnlineScan[]
    expect(r.status).toBe(200)
    expect(scans.map(s => s.status)).toEqual(['running', 'done', 'done'])
    expect(scans[1]!.modules.map(m => m.module_id)).toEqual(['nuclei', 'zap'])
    for (const id of [target.ancienne, 'pas-un-id', crypto.randomUUID()]) expect((await h.call(`/api/applications/${id}`, { client: viewer })).status).toBe(404)
  })

  it('partie seulement de l\'application vue : dit partiel', async () => {
    const s = await scan('suspendue', 1)
    await output(s, 'zap', { state: 'auth-required', reason: 'login' })
    expect((await list()).get('suspendue')).toMatchObject({ findings_partial: true, findings: { critical: 0, high: 0 } })
  })

  it('1.6.2 : un test d\'application ne se compare qu\'au précédent de la même application, et une analyse du code jamais à lui', async () => {
    await addTarget('suivie')
    const status = async (scanId: string) => (await q(`SELECT f.status, sf.is_new FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id WHERE sf.scan_id = $1`, [scanId])).rows[0]
    const code = async (hoursAgo: number) => {
      const s = await scan(null, hoursAgo)
      await q(`UPDATE scans SET trigger = 'manual' WHERE id = $1`, [s])
      await q(`INSERT INTO scan_findings (scan_id, finding_id, is_new) SELECT $1, id, true FROM findings WHERE fingerprint = repeat('c', 64)`, [s])
      return s
    }
    await q(`INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, status) VALUES ($1, repeat('c', 64), 'opengrep', 'r', 'sast', 'high', 'x', 'new')`, [project])
    await code(9)
    const first = await scan('suivie', 8)
    await output(first, 'zap', { state: 'reached' }, ['medium'])
    // Un test de l'application entre deux analyses du code ne rend rien « nouveau ».
    const later = await code(7)
    await finalizeScanFindings(h.db.pool, later, { complete: true })
    expect(await status(later)).toEqual({ status: 'new', is_new: false })
    // Partie cachée : rien n'est corrigé. Application entière : le résultat disparu est corrigé.
    const hidden = await scan('suivie', 6)
    await output(hidden, 'zap', { state: 'filtered' })
    await finalizeScanFindings(h.db.pool, hidden, { complete: true })
    expect((await status(first))?.status).toBe('new')
    await q(`DELETE FROM scans WHERE id = $1`, [hidden])
    const whole = await scan('suivie', 5)
    await output(whole, 'zap', { state: 'reached' })
    await finalizeScanFindings(h.db.pool, whole, { complete: true })
    expect((await status(first))?.status).toBe('fixed')
  })

  it('une analyse sans cible n\'enregistre aucun accès', async () => {
    const s = await scan(null, 1)
    await output(s, 'nuclei', { state: 'reached' })
    expect((await q('SELECT 1 FROM dast_access WHERE scan_id = $1', [s])).rowCount).toBe(0)
  })

  it('un test d\'application ne remplace pas le verdict du code ; il ne compte qu\'à défaut d\'analyse', async () => {
    await q('DELETE FROM scans')
    const test = await scan('portail', 1)
    const verdicts = async () => [await latestVerdict(h.db.pool, project, 'main'), (await lastVerdicts(h.db.pool)).find(v => v.project_id === project)?.verdict,
      (await h.call(`/api/projects/${project}`, { client: viewer })).data.project?.last_scan?.id]
    expect(await verdicts()).toEqual(['passed', 'passed', test])
    const code = await scan(null, 5)
    await q(`UPDATE scans SET trigger = 'manual', verdict = 'failed' WHERE id = $1`, [code])
    expect(await verdicts()).toEqual(['failed', 'failed', code])
  })

  it('connexion exigée', async () => {
    expect((await h.call('/api/applications')).status).toBe(401)
  })
})
