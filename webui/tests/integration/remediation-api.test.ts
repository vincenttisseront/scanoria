// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// API et passe de remédiation (0.9, chantier C) contre un vrai PostgreSQL 16,
// le faux serveur Ollama et une fausse forge Forgejo :
// - fix-api : GET/POST /api/findings/:id/fix (droits, sans connecteur rien ne
//   part, avec connecteur la tâche propose-fix passe par scanoria-ai), puis la
//   passe de remédiation construit le diff et lance la vérification ; une
//   seule remédiation active par résultat ;
// - remediation-api : liste d'un projet, « Lancer Renovate maintenant »
//   (état des modules absent, module absent, puis analyse de remédiation) ;
// - remediation-assess : PR Renovate ouverte analysée avec le profil des PR,
//   évaluation I13 demandée à l'IA puis publiée une fois, marquée IA ;
// - remediation-dependabot : PR Dependabot déjà ouverte rattachée, aucune PR
//   Renovate en double ; quarantaine H5 transmise à Renovate.

import { randomUUID } from 'node:crypto'
import { writeFile } from 'node:fs/promises'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startAiConsole, type AiConsole, type Client } from '../helpers/ai-console'
import { addPr, addRepo, startFakePrForge, type FakePrForge, type FakeRepoState } from '../helpers/fake-pr-forge'
import { getConfig } from '../../server/utils/config'
import { createForge } from '../../server/projects/forges'
import { notifyRemediationOpened } from '../../server/remediation/notify'
import { setConsoleUrl } from '../../server/forges/context'
import { catalogEntry, readPlanCatalog } from '../../server/scans/plan'
import { enqueueRemediation, remediationJobFor, remediationPlan } from '../../server/remediation/renovate'
import { readModulesState } from '../../server/utils/catalog'
import { remediationTick } from '../../server/remediation/tick'

const HOST = 'forge.exemple.test'
const COMMIT = 'e'.repeat(40)
const DIGEST = `sha256:${'b'.repeat(64)}`
const FILE = ['import subprocess', '', '', 'def archive(name):', '    subprocess.call("tar czf out.tgz " + name, shell=True)', '    return "out.tgz"', ''].join('\n')

const manifest = (id: string, categories: string[], network = 'none') => ({
  id, name: id, type: 'scanner', version: '1.0.0', categories, license: { spdx: 'Apache-2.0', restrictions: 'none' },
  image: `ghcr.io/exemple/${id}@${DIGEST}`, requires: { modules: [], feeds: [] }, conflicts: [],
  outputs: { sarif: { path: `/out/${id}.sarif`, version: '2.1.0' } },
  scan: { inputs: ['repo'], command: [id], timeout_s: 300, network },
})
const installed = (id: string) => ({ id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: '2026-11-29T08:00:00Z', options: {}, testbed: null, route: null, last_error: null })

describe.skipIf(!DATABASE_URL)('remédiation : API, passe et évaluation I13 (PostgreSQL réel, faux Ollama, fausse forge)', () => {
  let c: AiConsole
  let forge: FakePrForge
  let repo: FakeRepoState
  let viewer: Client
  let operator: Client
  let projectId: string
  let findingId: string
  const tickCfg = () => ({ modulesStateFile: getConfig().modulesStateFile, catalogIndexFile: getConfig().catalogIndexFile })
  const writeModules = async (ids: string[] | null) => {
    if (ids === null) return writeFile(getConfig().modulesStateFile, 'pas du JSON')
    await writeFile(getConfig().modulesStateFile, JSON.stringify({ version: 1, updated_at: '2026-11-29T08:00:00Z', operations: [], modules: ids.map(installed) }))
    await writeFile(getConfig().catalogIndexFile, JSON.stringify({ schema: 1, version: 1, generated_at: '2026-11-29T00:00:00Z', packs: [],
      modules: [manifest('bandit', ['sast']), manifest('renovate', ['system'], 'forge')] }))
  }

  beforeAll(async () => {
    c = await startAiConsole('remediation-api')
    forge = await startFakePrForge(HOST)
    repo = addRepo(forge, 'equipe/app')
    repo.files = { 'app/run.py': FILE }
    setConsoleUrl('https://analyse.exemple.test')
    viewer = await c.login('lectrice', 'viewer')
    operator = await c.login('operatrice', 'operator')
    const f = await createForge(c.db.pool, { kind: 'forgejo', name: 'Forge', base_url: `https://${HOST}`, token: forge.token, discovery: false }, { type: 'system' })
    projectId = (await c.db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, forge_id, repo_full_name, profile_id, gate_id)
       VALUES ('app', 'App', 'git', $2, 'main', $1, 'equipe/app', (SELECT id FROM profiles WHERE slug = 'complet'), (SELECT id FROM gates WHERE slug = 'defaut'))
       RETURNING id::text`, [f.forge.id, `https://${HOST}/equipe/app.git`])).rows[0]!.id
    const g = (await c.db.pool.query('SELECT id::text, slug, rules FROM gates WHERE slug = $1', ['defaut'])).rows[0]
    const p = (await c.db.pool.query(`SELECT id::text, slug FROM profiles WHERE slug = 'complet'`)).rows[0]
    const plan = remediationPlan({ entry: catalogEntry(manifest('bandit', ['sast']))!, module: installed('bandit') as never, ref: 'main', commit: COMMIT,
      profile: { id: p.id, slug: p.slug, categories: ['sast'], include_modules: [], exclude_modules: [] }, gate: { id: g.id, slug: g.slug, rules: g.rules } })
    const scan = (await c.db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, plan, finished_at)
       SELECT id, 1, 'manual', 50, 'main', $2, profile_id, gate_id, 'done', $3, now() FROM projects WHERE id = $1 RETURNING id::text`,
      [projectId, COMMIT, JSON.stringify(plan)])).rows[0]!.id
    findingId = (await c.db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, start_line, end_line, last_scan_id)
       VALUES ($1, $2, 'bandit', 'B602', 'sast', 'high', 'subprocess call with shell=True identified', 'app/run.py', 5, 5, $3) RETURNING id::text`,
      [projectId, '9'.repeat(64), scan])).rows[0]!.id
  }, 60_000)

  afterAll(async () => {
    await forge?.close()
    await c?.close()
  })

  it('fix-api : droits, aucun envoi sans connecteur, tâche propose-fix puis vérification lancée par la passe', async () => {
    expect((await c.call(`/api/findings/${findingId}/fix`)).status).toBe(401)
    expect((await c.call(`/api/findings/${findingId}/fix`, { client: viewer })).data).toEqual({ remediation: null, task: null })
    expect((await c.call(`/api/findings/${randomUUID()}/fix`, { client: viewer })).status).toBe(404)
    expect((await c.call('/api/findings/pas-un-uuid/fix', { client: viewer })).status).toBe(404)
    expect((await c.call(`/api/findings/${findingId}/fix`, { method: 'POST', client: viewer, json: {} })).status).toBe(403)
    expect((await c.call(`/api/findings/${findingId}/fix`, { method: 'POST', client: operator, json: { locale: 'de' } })).status).toBe(400)
    // Sans connecteur : rien n'est envoyé, la console le dit.
    const off = await c.call(`/api/findings/${findingId}/fix`, { method: 'POST', client: operator, json: {} })
    expect(off).toMatchObject({ status: 409, data: { data: { code: 'E_FIX_AI_UNAVAILABLE' } } })
    expect(c.fake.requests.filter(r => r.path === '/api/chat')).toHaveLength(0)

    await c.setConnector(true)
    const on = await c.call(`/api/findings/${findingId}/fix`, { method: 'POST', client: operator, json: { locale: 'fr' } })
    expect(on.status).toBe(200)
    const taskId = on.data.task_id as string
    const audit = (await c.db.pool.query(`SELECT outcome, details FROM audit_log WHERE action = 'remediation.fix.request' ORDER BY id`)).rows
    expect(audit.map(a => a.outcome)).toEqual(['failure', 'success'])
    const ctx = (await c.db.pool.query('SELECT context, priority FROM ai_tasks WHERE id = $1', [taskId])).rows[0]
    expect(ctx.context).toMatchObject({ path: 'app/run.py', first_line: 1, language: 'python' })
    await c.drain()
    expect((await c.call(`/api/findings/${findingId}/fix`, { client: viewer })).data.task).toMatchObject({ id: taskId, status: 'done' })
    // L'extrait envoyé ne contient que le fichier du résultat, jamais le jeton de la forge.
    expect(c.fake.requests.map(r => r.body).join('\n')).not.toContain(forge.token)

    await remediationTick(c.db.pool, tickCfg(), () => {})
    const fix = (await c.call(`/api/findings/${findingId}/fix`, { client: viewer })).data
    expect(fix.remediation).toMatchObject({ source: 'ai-fix', state: 'verifying', finding_id: findingId, model: expect.any(String) })
    expect(fix.remediation.diff).toContain('-    subprocess.call("tar czf out.tgz " + name, shell=True)')
    const v = (await c.db.pool.query(`SELECT trigger, status, priority, remediation_id::text FROM scans WHERE id = $1`, [fix.remediation.verify_scan_id])).rows[0]
    expect(v).toMatchObject({ trigger: 'verify', status: 'queued', remediation_id: fix.remediation.id })
    // Une seule remédiation active par résultat ; la passe ne redemande rien.
    expect((await c.call(`/api/findings/${findingId}/fix`, { method: 'POST', client: operator, json: {} })).data.data.code).toBe('E_FIX_ACTIVE')
    await remediationTick(c.db.pool, tickCfg(), () => {})
    expect((await c.db.pool.query(`SELECT count(*)::int AS n FROM ai_tasks WHERE kind = 'propose-fix'`)).rows[0].n).toBe(1)
  }, 60_000)

  it('remediation-api : liste du projet et « Lancer Renovate maintenant »', async () => {
    const list = await c.call(`/api/projects/${projectId}/remediations`, { client: viewer })
    expect(list.status).toBe(200)
    expect(list.data.remediations.map((r: { source: string, state: string }) => `${r.source}/${r.state}`)).toEqual(['ai-fix/verifying'])
    expect((await c.call(`/api/projects/${projectId}/remediations?state=open`, { client: viewer })).data.remediations).toEqual([])
    expect((await c.call(`/api/projects/${projectId}/remediations?state=autre`, { client: viewer })).status).toBe(400)
    expect((await c.call(`/api/projects/${randomUUID()}/remediations`, { client: viewer })).status).toBe(404)

    const url = `/api/projects/${projectId}/remediations/renovate`
    expect((await c.call(url, { method: 'POST', client: viewer })).status).toBe(403)
    await writeModules(null)
    expect((await c.call(url, { method: 'POST', client: operator })).status).toBe(503)
    await writeModules(['bandit'])
    expect((await c.call(url, { method: 'POST', client: operator })).data.data.code).toBe('E_REMEDIATION_UNAVAILABLE')
    await writeModules(['bandit', 'renovate'])
    // Aucune dépendance vulnérable : rien à faire.
    expect((await c.call(url, { method: 'POST', client: operator })).status).toBe(409)
    await c.db.pool.query(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, vuln_ids, package, path)
       VALUES ($1, $2, 'osv-scanner', 'GHSA-xvch-5gv4-984h', 'sca', 'critical', 'minimist', '{CVE-2021-44906}', $3, 'package.json')`,
      [projectId, '8'.repeat(64), JSON.stringify({ ecosystem: 'npm', name: 'minimist', version: '1.2.5', fixed: ['1.2.6'] })])
    const ok = await c.call(url, { method: 'POST', client: operator })
    expect(ok.status).toBe(200)
    const s = (await c.db.pool.query('SELECT trigger, status, ref FROM scans WHERE id = $1', [ok.data.scan_id])).rows[0]
    expect(s).toEqual({ trigger: 'remediation', status: 'queued', ref: 'remediation:main' })
    const audit = (await c.db.pool.query(`SELECT outcome FROM audit_log WHERE action = 'remediation.renovate' ORDER BY id`)).rows.map(a => a.outcome)
    expect(audit).toEqual(['failure', 'failure', 'success'])
    await writeModules([])
  })

  it('remediation-assess : PR Renovate analysée (profil des PR), évaluation I13 publiée une fois, marquée IA', async () => {
    addPr(repo, { number: 5, head_ref: 'scanoria/renovate-minimist', author: 'scanoria-bot', files: ['package.json'] })
    const rid = (await c.db.pool.query<{ id: string }>(
      `INSERT INTO remediations (project_id, source, state, package, branch, pr_external_id)
       VALUES ($1, 'renovate', 'open', $2, 'scanoria/renovate-minimist', '5') RETURNING id::text`,
      [projectId, JSON.stringify({ ecosystem: 'npm', name: 'minimist', from: '1.2.5', to: '1.2.8', vuln_ids: ['CVE-2021-44906'], upgrades: [{ name: 'minimist', from: '1.2.5', to: '1.2.8', package_file: 'package.json' }] })])).rows[0]!.id
    await remediationTick(c.db.pool, tickCfg(), () => {})
    expect((await c.db.pool.query(`SELECT count(*)::int AS n FROM scans WHERE project_id = $1 AND ref = 'refs/pull/5/head'`, [projectId])).rows[0].n).toBe(1)
    const task = (await c.db.pool.query(`SELECT id::text, context FROM ai_tasks WHERE kind = 'assess-remediation' AND subject_id = $1`, [rid])).rows[0]
    expect(task.context).toMatchObject({ usage_known: false, upgrades: [{ name: 'minimist', to: '1.2.8' }] })
    await c.drain()
    await remediationTick(c.db.pool, tickCfg(), () => {})
    const comments = repo.comments.get(5) ?? []
    expect(comments).toHaveLength(1)
    expect(comments[0]!.body).toContain('proposée par IA')
    expect(comments[0]!.body).toContain('1.2.8')
    expect((await c.db.pool.query('SELECT pr_comment_id FROM remediations WHERE id = $1', [rid])).rows[0].pr_comment_id).toBe(String(comments[0]!.id))
    // Seconde passe : ni nouveau commentaire, ni nouvelle analyse du même commit, ni fusion.
    await remediationTick(c.db.pool, tickCfg(), () => {})
    expect(repo.comments.get(5)).toHaveLength(1)
    expect((await c.db.pool.query(`SELECT count(*)::int AS n FROM scans WHERE ref = 'refs/pull/5/head'`)).rows[0].n).toBe(1)
    expect(forge.requests.some(r => /merge/.test(r.path))).toBe(false)
    expect((await c.call(`/api/projects/${projectId}/remediations?state=open`, { client: viewer })).data.remediations[0]).toMatchObject({ source: 'renovate', pr_number: 5 })
    // F10 (contrat 43) : « PR de remédiation ouverte », une seule fois, données structurées seulement.
    const ch = (await c.db.pool.query<{ id: string }>(`INSERT INTO notification_channels (kind, name, config) VALUES ('smtp', 'Équipe', '{}') RETURNING id::text`)).rows[0]!.id
    await c.db.pool.query(`INSERT INTO notification_subscriptions (channel_id, event) VALUES ($1, 'remediation.opened')`, [ch])
    await notifyRemediationOpened(c.db.pool, rid)
    await notifyRemediationOpened(c.db.pool, rid)
    expect((await c.db.pool.query('SELECT event, dedup_key, project_id::text FROM notification_deliveries WHERE channel_id = $1', [ch])).rows)
      .toEqual([{ event: 'remediation.opened', dedup_key: `remediation.opened:${rid}`, project_id: projectId }])
    await notifyRemediationOpened(c.db.pool, randomUUID())
    expect((await c.db.pool.query('SELECT count(*)::int AS n FROM notification_deliveries')).rows[0].n).toBe(1)
  }, 60_000)

  it('remediation-guards : PR qui n\'est pas sur la branche de l\'appliance jamais suivie, vérification jamais conclue expirée', async () => {
    addPr(repo, { number: 6, head_ref: 'feat/humaine', author: 'dev-une', files: ['package.json'] })
    const rid = (await c.db.pool.query<{ id: string }>(
      `INSERT INTO remediations (project_id, source, state, package, branch, pr_external_id)
       VALUES ($1, 'renovate', 'open', $2, 'scanoria/renovate-lodash', '6') RETURNING id::text`,
      [projectId, JSON.stringify({ ecosystem: 'npm', name: 'lodash', from: '4.17.20', to: '4.17.21' })])).rows[0]!.id
    await remediationTick(c.db.pool, tickCfg(), () => {})
    expect((await c.db.pool.query('SELECT state, error FROM remediations WHERE id = $1', [rid])).rows[0]).toMatchObject({ state: 'error', error: expect.stringContaining('E_REMEDIATION_FORGE') })
    expect(repo.comments.get(6) ?? []).toHaveLength(0)
    expect((await c.db.pool.query(`SELECT count(*)::int AS n FROM scans WHERE ref = 'refs/pull/6/head'`)).rows[0].n).toBe(0)
    // Vérification restée sans conclusion plus d'un jour : en erreur, une nouvelle demande redevient possible.
    await c.db.pool.query(`UPDATE remediations SET updated_at = now() - interval '2 days' WHERE source = 'ai-fix' AND state = 'verifying'`)
    await remediationTick(c.db.pool, tickCfg(), () => {})
    expect((await c.db.pool.query(`SELECT state, error FROM remediations WHERE source = 'ai-fix'`)).rows).toEqual([{ state: 'error', error: expect.stringContaining('E_REMEDIATION_TIMEOUT') }])
    expect((await c.call(`/api/findings/${findingId}/fix`, { method: 'POST', client: operator, json: {} })).status).toBe(200)
  }, 60_000)

  it('W13 : alerte de veille avec version corrigée → Renovate sans attendre l\'intervalle, une fois par alerte', async () => {
    await writeModules(['bandit', 'renovate'])
    try {
      const count = async () => (await c.db.pool.query(`SELECT count(*)::int AS n FROM scans WHERE project_id = $1 AND trigger = 'remediation'`, [projectId])).rows[0].n as number
      // Remédiation récente terminée : l'intervalle de 24 h la protège.
      await c.db.pool.query(`UPDATE scans SET status = 'done', finished_at = now(), queued_at = now() - interval '1 hour' WHERE trigger = 'remediation'`)
      const before = await count()
      await remediationTick(c.db.pool, tickCfg(), () => {})
      expect(await count()).toBe(before)
      const minimist = (await c.db.pool.query<{ id: string }>(`SELECT id::text FROM findings WHERE fingerprint = $1`, ['8'.repeat(64)])).rows[0]!.id
      // Reprise sans alerte (mise en service) : rien.
      await c.db.pool.query(
        `INSERT INTO veille_alerts (finding_id, project_id, advisory, reasons, baseline, alerted_at, updated_at) VALUES ($1, $2, 'CVE-2021-44906', '{exploited}', true, now(), now())`,
        [minimist, projectId])
      await remediationTick(c.db.pool, tickCfg(), () => {})
      expect(await count()).toBe(before)
      await c.db.pool.query(`UPDATE veille_alerts SET baseline = false, alerted_at = now() WHERE finding_id = $1`, [minimist])
      await remediationTick(c.db.pool, tickCfg(), () => {})
      expect(await count()).toBe(before + 1)
      // Déjà servie depuis l'alerte : rien de plus.
      await c.db.pool.query(`UPDATE scans SET status = 'done', finished_at = now() WHERE trigger = 'remediation'`)
      await remediationTick(c.db.pool, tickCfg(), () => {})
      expect(await count()).toBe(before + 1)
    }
    finally {
      await writeModules([])
    }
  })

  it('remediation-dependabot : PR Dependabot ouverte rattachée, aucune PR Renovate en double, quarantaine H5 transmise', async () => {
    await writeModules(['bandit', 'renovate'])
    await c.db.pool.query(`UPDATE scans SET status = 'cancelled' WHERE project_id = $1 AND trigger = 'remediation' AND status = 'queued'`, [projectId])
    const state = await readModulesState(getConfig().modulesStateFile)
    const catalog = await readPlanCatalog(getConfig().catalogIndexFile)
    // Forge Forgejo (pas de Dependabot) : une PR qui en a l'apparence n'est jamais rattachée.
    addPr(repo, { number: 7, head_ref: 'dependabot/npm_and_yarn/minimist-1.2.8', author: 'dependabot[bot]', title: 'Bump minimist from 1.2.5 to 1.2.8', files: ['package.json'] })
    const viaForgejo = await enqueueRemediation(c.db.pool, { projectId, installed: state.modules, catalog })
    expect(viaForgejo).toBeTruthy()
    expect((await c.db.pool.query(`SELECT count(*)::int AS n FROM remediations WHERE source = 'dependabot'`)).rows[0].n).toBe(0)
    await c.db.pool.query(`UPDATE scans SET status = 'cancelled' WHERE id = $1`, [viaForgejo])
    // GitHub : minimist 1.2.5 vulnérable (corrigé en 1.2.6), Dependabot propose déjà 1.2.8 ; une PR humaine au titre semblable est ignorée.
    const github = async () => ({ kind: 'github' as const, prs: [
      { number: 7, head_sha: COMMIT, head_ref: 'dependabot/npm_and_yarn/minimist-1.2.8', base_sha: COMMIT, base_ref: 'main', author: 'dependabot[bot]', draft: false, title: 'Bump minimist from 1.2.5 to 1.2.8' },
      { number: 8, head_sha: COMMIT, head_ref: 'feat/minimist', base_sha: COMMIT, base_ref: 'main', author: 'dev-une', draft: false, title: 'Bump minimist from 1.2.5 to 1.2.8' },
    ] })
    expect(await enqueueRemediation(c.db.pool, { projectId, installed: state.modules, catalog, openPullRequests: github })).toBeNull()
    const bots = (await c.db.pool.query(`SELECT state, pr_external_id, branch, package FROM remediations WHERE project_id = $1 AND source = 'dependabot'`, [projectId])).rows
    expect(bots).toEqual([{ state: 'open', pr_external_id: '7', branch: 'dependabot/npm_and_yarn/minimist-1.2.8',
      package: expect.objectContaining({ ecosystem: 'npm', name: 'minimist', from: '1.2.5', to: '1.2.8' }) }])
    // Une seconde passe ne crée pas de doublon.
    expect(await enqueueRemediation(c.db.pool, { projectId, installed: state.modules, catalog, openPullRequests: github })).toBeNull()
    expect((await c.db.pool.query(`SELECT count(*)::int AS n FROM remediations WHERE source = 'dependabot'`)).rows[0].n).toBe(1)
    // Suivie par la passe (état relu), jamais analysée ni commentée au titre de la remédiation.
    await remediationTick(c.db.pool, tickCfg(), () => {})
    expect((await c.db.pool.query(`SELECT state FROM remediations WHERE source = 'dependabot'`)).rows).toEqual([{ state: 'open' }])
    expect((await c.db.pool.query(`SELECT count(*)::int AS n FROM scans WHERE ref = 'refs/pull/7/head'`)).rows[0].n).toBe(0)
    expect(repo.comments.get(7) ?? []).toHaveLength(0)
    // Une autre dépendance vulnérable part vers Renovate, seule, avec la quarantaine du gate (7 jours par défaut).
    await c.db.pool.query(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, vuln_ids, package, path)
       VALUES ($1, $2, 'osv-scanner', 'GHSA-p6mc-m468-83gw', 'sca', 'high', 'lodash', '{CVE-2020-8203}', $3, 'package.json')`,
      [projectId, '7'.repeat(64), JSON.stringify({ ecosystem: 'npm', name: 'lodash', version: '4.17.15', fixed: ['4.17.19'] })])
    const scanId = await enqueueRemediation(c.db.pool, { projectId, installed: state.modules, catalog, openPullRequests: github })
    expect(scanId).toBeTruthy()
    const job = await remediationJobFor(c.db.pool, { id: scanId!, project_id: projectId }, {})
    expect(job?.packages.map(p => p.name)).toEqual(['lodash'])
    expect(job?.min_release_age_days).toBe(7)
    // Forge muette : Renovate part avec toutes les dépendances restantes.
    await c.db.pool.query(`UPDATE scans SET status = 'cancelled' WHERE id = $1`, [scanId])
    await c.db.pool.query(`UPDATE remediations SET state = 'closed' WHERE source = 'dependabot'`)
    const failing = await enqueueRemediation(c.db.pool, { projectId, installed: state.modules, catalog, openPullRequests: () => Promise.reject(new Error('forge muette')) })
    expect(failing).toBeTruthy()
    expect((await remediationJobFor(c.db.pool, { id: failing!, project_id: projectId }, {}))?.packages.map(p => p.name).sort((a, b) => a.localeCompare(b))).toEqual(['lodash', 'minimist'])
    await c.db.pool.query(`UPDATE scans SET status = 'cancelled' WHERE id = $1`, [failing])
    await writeModules([])
  }, 60_000)
})
