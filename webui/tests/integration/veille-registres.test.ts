// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (docs/VEILLE.md) contre un vrai PostgreSQL 16 : notes de version
// amont (W10). Dépôts des dépendances directes des derniers SBOM demandés au
// helper (une demande par heure, chaque dépôt une fois par jour), releases
// gardées seulement si leurs notes parlent de sécurité, dépôt « unfinished »
// relu ensuite ; page Veille (projets qui ont une version plus ancienne) ;
// tâche IA : rien d'un projet « aucun envoi à l'IA ». Alertes des forges
// (W11) : lecture périodique (6 h par projet), alertes remplacées seulement
// après une lecture réussie, vue du projet (vue aussi par Scanoria ou non),
// trou de couverture « forge-only » pour une analyse de la branche
// principale seulement.

import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { applyUpstreamResults, dueUpstreamRepos, requestUpstreamReleases } from '../../server/veille/upstream'
import { readUpstreamRelease } from '../../server/ai/tasks/upstream'
import { forgeAlertsPass, recordForgeAlertCoverage, type AlertRead, type ForgeAlert } from '../../server/forges/alerts'

const iso = (offsetDays: number) => new Date(Date.now() + offsetDays * 86_400_000).toISOString().replace(/\.\d{3}Z$/, 'Z')

describe.skipIf(!DATABASE_URL)('veille 1.3.5 : notes de version amont (PostgreSQL réel)', () => {
  let h: Harness
  let viewer: Client
  const p: Record<string, string> = {}

  const q = async <T = Record<string, unknown>>(sql: string, params: unknown[] = []) => (await h.db.pool.query(sql, params)).rows as T[]
  async function project(slug: string, optOut = false): Promise<string> {
    const id = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, ai_opt_out)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $2) RETURNING id`, [slug, optOut]))[0]!.id
    const scan = (await q<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at)
       VALUES ($1, 1, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done', now()) RETURNING id`, [id]))[0]!.id
    p[`${slug}:scan`] = scan
    return id
  }
  async function component(slug: string, purl: string, direct: boolean, published: string | null) {
    const m = /^pkg:([^/]+)\/(.+)@(.+)$/.exec(purl)!
    await q(`INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version, licenses, direct, published_at)
             VALUES ($1, $2, $3, $4, $5, $6, '{MIT}', $7, $8)`, [p[`${slug}:scan`], p[slug], purl, m[1], m[2], m[3], direct, published])
  }
  const requests = () => q<{ id: string, params: { repos: string[] }, file_name: string }>(
    `SELECT id::text, params, file_name FROM helper_requests WHERE type = 'upstream-releases' ORDER BY created_at`)
  async function answer(id: string, repos: Record<string, unknown>) {
    await q(`UPDATE helper_requests SET status = 'ok', code = 'OK', finished_at = now(), output = $2 WHERE id = $1`, [id, JSON.stringify({ repos, stats: {} })])
  }

  beforeAll(async () => {
    h = await startHarness('veille-registres')
    viewer = await h.login('r-viewer', 'viewer')
    p.web = await project('web')
    p.prive = await project('prive', true)
    await component('web', 'pkg:npm/fusion@2.4.0', true, iso(-60))
    await component('web', 'pkg:npm/rapide@1.0.0', true, iso(-1))
    await component('web', 'pkg:npm/indirect@1.0.0', false, iso(-60))
    await component('prive', 'pkg:npm/secret@3.0.0', true, iso(-60))
    await q(`INSERT INTO package_signals (purl, signals, repo, checked_at) VALUES
      ('pkg:npm/fusion@2.4.0', '{}', 'github.com/exemple/fusion', now()),
      ('pkg:npm/rapide@1.0.0', '{}', 'github.com/exemple/rapide', now()),
      ('pkg:npm/indirect@1.0.0', '{}', 'github.com/exemple/indirect', now()),
      ('pkg:npm/secret@3.0.0', '{}', 'github.com/exemple/secret', now())`)
  })

  afterAll(async () => {
    await h?.close()
  })

  it('dépôts des dépendances directes seulement ; une demande à la fois', async () => {
    expect(await dueUpstreamRepos(h.db.pool)).toEqual(['github.com/exemple/fusion', 'github.com/exemple/rapide', 'github.com/exemple/secret'])
    expect(await requestUpstreamReleases(h.db.pool, join(h.root, 'requests'))).toBe(3)
    expect(await requestUpstreamReleases(h.db.pool, join(h.root, 'requests'))).toBe(0)
    const [req] = await requests()
    expect(req!.params.repos).toEqual(['exemple/fusion', 'exemple/rapide', 'exemple/secret'])
    const file = JSON.parse(await readFile(join(h.root, 'requests', 'incoming', req!.file_name), 'utf8'))
    expect(file).toMatchObject({ type: 'upstream-releases', params: { repos: ['exemple/fusion', 'exemple/rapide', 'exemple/secret'] }, requested_by: { user_id: 0 } })
  })

  it('releases gardées sur mots-clés ; dépôt inachevé relu ensuite ; lien d’un autre dépôt ignoré', async () => {
    const [req] = await requests()
    const rel = (repo: string, tag: string, text: string, at = iso(-5)) => ({ tag, title: tag, url: `https://github.com/${repo}/releases/tag/${tag}`, published_at: at, text })
    await answer(req!.id, {
      'exemple/fusion': { status: 'ok', entries: [
        rel('exemple/fusion', 'v2.4.1', 'Fix prototype pollution in merge() (CVE-2026-10001).'),
        rel('exemple/fusion', 'v2.4.0', 'New merge options.', iso(-60)),
        rel('exemple/fusion', 'v1.0.0', 'Security fix for an old flaw.', iso(-400)),
        { ...rel('exemple/fusion', 'v9', 'Security'), url: 'https://github.com/piege/fusion/releases/tag/v9' },
      ] },
      'exemple/rapide': { status: 'unfinished', entries: [] },
      'exemple/secret': { status: 'ok', entries: [rel('exemple/secret', 'v3.0.1', 'Fixed an SSRF in the proxy.')] },
      '../piege': { status: 'ok', entries: [] },
    })
    const fresh = await applyUpstreamResults(h.db.pool)
    expect(fresh.sort((a, b) => a.localeCompare(b))).toEqual(['github.com/exemple/fusion@v2.4.1', 'github.com/exemple/secret@v3.0.1'])
    expect(await applyUpstreamResults(h.db.pool)).toEqual([])
    expect(await q(`SELECT repo, tag, keywords, advisory_ids FROM upstream_releases ORDER BY repo, tag`)).toEqual([
      { repo: 'github.com/exemple/fusion', tag: 'v2.4.1', keywords: ['advisory-id', 'prototype-pollution'], advisory_ids: ['CVE-2026-10001'] },
      { repo: 'github.com/exemple/secret', tag: 'v3.0.1', keywords: ['ssrf'], advisory_ids: [] },
    ])
    expect(await q(`SELECT repo, status FROM upstream_repos ORDER BY repo`)).toEqual([
      { repo: 'github.com/exemple/fusion', status: 'ok' }, { repo: 'github.com/exemple/secret', status: 'ok' },
    ])
    // Moins d'une heure après la précédente : rien ; ensuite seul le dépôt inachevé est redemandé.
    expect(await requestUpstreamReleases(h.db.pool, join(h.root, 'requests'))).toBe(0)
    await q(`UPDATE helper_requests SET created_at = created_at - interval '2 hours' WHERE type = 'upstream-releases'`)
    expect(await requestUpstreamReleases(h.db.pool, join(h.root, 'requests'))).toBe(1)
    expect((await requests()).at(-1)!.params.repos).toEqual(['exemple/rapide'])
  })

  it('page Veille : projets qui ont une version plus ancienne, lecteur requis, filtre par projet', async () => {
    expect((await h.call('/api/veille/upstream')).status).toBe(401)
    const r = await h.call('/api/veille/upstream', { client: viewer })
    expect(r.status).toBe(200)
    const fusion = r.data.items.find((i: { repo: string }) => i.repo === 'github.com/exemple/fusion')
    expect(fusion).toMatchObject({ tag: 'v2.4.1', subject: 'github.com/exemple/fusion@v2.4.1', keywords: ['advisory-id', 'prototype-pollution'] })
    expect(fusion.projects).toEqual([{ id: p.web, slug: 'web', name: 'web', component: 'fusion', versions: ['2.4.0'], behind: true }])
    const only = await h.call(`/api/veille/upstream?project_id=${p.web}`, { client: viewer })
    expect(only.data.items.map((i: { repo: string }) => i.repo)).toEqual(['github.com/exemple/fusion'])
    expect((await h.call('/api/veille/upstream?days=7', { client: viewer })).status).toBe(400)
  })

  it('tâche IA : texte public d’un dépôt utilisé par un projet qui accepte l’IA seulement', async () => {
    const ok = await readUpstreamRelease.load(h.db.pool, { projectId: null, subjectId: 'github.com/exemple/fusion@v2.4.1' })
    expect(ok).toMatchObject({ repo: 'github.com/exemple/fusion', tag: 'v2.4.1', advisory_ids: ['CVE-2026-10001'] })
    expect(ok!.notes).toContain('prototype pollution')
    expect(await readUpstreamRelease.load(h.db.pool, { projectId: null, subjectId: 'github.com/exemple/secret@v3.0.1' })).toBeNull()
    expect(await readUpstreamRelease.load(h.db.pool, { projectId: null, subjectId: 'github.com/exemple/fusion@absent' })).toBeNull()
  })

  describe('alertes des forges (W11)', () => {
    const alert = (key: string, ids: string[], pkg: string, severity: ForgeAlert['severity'] = 'high'): ForgeAlert => ({
      source: 'dependabot', key, ids, ecosystem: 'npm', package: pkg, manifest: 'package-lock.json', severity, summary: 's', url: `https://github.com/equipe/app/security/dependabot/${key}`, created_on: null,
    })
    let forgeProject: string
    let scan: string
    let prScan: string

    beforeAll(async () => {
      const forge = (await q<{ id: string }>(`INSERT INTO forges (kind, name, base_url, discovery) VALUES ('github', 'gh-veille', 'https://github.com', false) RETURNING id::text`))[0]!.id
      forgeProject = (await q<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, forge_id, repo_full_name, default_branch, repo_url)
         VALUES ('app', 'app', 'git', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $1, 'equipe/app', 'main', 'https://github.com/equipe/app.git') RETURNING id::text`, [forge]))[0]!.id
      const mk = async (n: number, pr: string | null) => (await q<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at, pull_request)
         VALUES ($1, $2, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done', now(), $3) RETURNING id::text`,
        [forgeProject, n, pr]))[0]!.id
      scan = await mk(1, null)
      prScan = await mk(2, JSON.stringify({ number: 3, base_sha: 'a'.repeat(40), author: 'x' }))
      const f = (await q<{ id: string }>(
        `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, vuln_ids, status, last_scan_id)
         VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), 'osv-scanner', 'GHSA-xvch-5gv4-984h', 'sca', 'critical', 't', 'package-lock.json',
                 '{GHSA-XVCH-5GV4-984H}', 'new', $2) RETURNING id::text`, [forgeProject, scan]))[0]!.id
      await q('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scan, f])
    })

    it('passe : projets avec forge, 6 h entre deux lectures ; échec sans perdre les alertes', async () => {
      let reply: AlertRead = { state: 'ok', detail: null, truncated: false, alerts: [alert('1', ['GHSA-xvch-5gv4-984h', 'CVE-2021-44906'], 'minimist', 'critical'), alert('2', ['CVE-2026-20002'], 'fusion'), alert('2', ['CVE-2026-20002'], 'fusion')] }
      const seen: string[] = []
      const read = async (_a: unknown, repo: string) => {
        seen.push(repo)
        return reply
      }
      const now = new Date()
      // Budget de temps épuisé : rien n'est lu, le projet passe à la passe suivante.
      expect(await forgeAlertsPass(h.db.pool, now, read, -1)).toEqual({ projects: 0, alerts: 0, errors: 0 })
      expect(seen).toEqual([])
      expect(await forgeAlertsPass(h.db.pool, now, read)).toEqual({ projects: 1, alerts: 3, errors: 0 })
      expect(seen).toEqual(['equipe/app'])
      expect(await forgeAlertsPass(h.db.pool, new Date(now.getTime() + 3_600_000), read)).toMatchObject({ projects: 0 })
      expect(await q(`SELECT alert_key, ids, severity FROM forge_alerts WHERE project_id = $1 ORDER BY alert_key`, [forgeProject])).toEqual([
        { alert_key: '1', ids: ['GHSA-xvch-5gv4-984h', 'CVE-2021-44906'], severity: 'critical' }, { alert_key: '2', ids: ['CVE-2026-20002'], severity: 'high' },
      ])
      reply = { state: 'permission-missing', detail: 'E_FORGE_AUTH (403)', truncated: false, alerts: [] }
      expect(await forgeAlertsPass(h.db.pool, new Date(now.getTime() + 7 * 3_600_000), read)).toMatchObject({ projects: 1, errors: 0 })
      expect(await q(`SELECT state, detail, alerts FROM forge_alert_state WHERE project_id = $1`, [forgeProject])).toEqual([{ state: 'permission-missing', detail: 'E_FORGE_AUTH (403)', alerts: 2 }])
      expect((await q(`SELECT 1 FROM forge_alerts WHERE project_id = $1`, [forgeProject]))).toHaveLength(2)
      // Lecture réussie : l'alerte fermée dans la forge disparaît.
      reply = { state: 'ok', detail: null, truncated: false, alerts: [alert('1', ['GHSA-xvch-5gv4-984h'], 'minimist', 'critical'), alert('3', ['CVE-2026-30003'], 'autre', 'low')] }
      await forgeAlertsPass(h.db.pool, new Date(now.getTime() + 14 * 3_600_000), read)
      expect((await q<{ alert_key: string }>(`SELECT alert_key FROM forge_alerts WHERE project_id = $1 ORDER BY 1`, [forgeProject])).map(r => r.alert_key)).toEqual(['1', '3'])
    })

    it('vue du projet : vue par Scanoria ou par la forge seule ; lecteur requis', async () => {
      expect((await h.call(`/api/projects/${forgeProject}/forge-alerts`)).status).toBe(401)
      const r = await h.call(`/api/projects/${forgeProject}/forge-alerts`, { client: viewer })
      expect(r.status).toBe(200)
      expect(r.data).toMatchObject({ state: 'ok', forge: 'github', truncated: false })
      expect(r.data.alerts.map((a: { key: string, seen: boolean }) => [a.key, a.seen])).toEqual([['3', false], ['1', true]])
      expect((await h.call(`/api/projects/00000000-0000-4000-8000-000000000000/forge-alerts`, { client: viewer })).status).toBe(404)
      const none = await h.call(`/api/projects/${p.web}/forge-alerts`, { client: viewer })
      expect(none.data).toMatchObject({ state: null, forge: null, alerts: [] })
    })

    it('trou « forge-only » : branche principale seulement, retiré quand tout est vu', async () => {
      expect(await recordForgeAlertCoverage(h.db.pool, { scanId: scan })).toBe(1)
      const cov = await q<{ coverage: { gaps: unknown[] } }>('SELECT coverage FROM scans WHERE id = $1', [scan])
      expect(cov[0]!.coverage.gaps).toContainEqual({ kind: 'forge-only', count: 1, source: 'dependabot', sample: ['CVE-2026-30003 (autre)'] })
      expect(await recordForgeAlertCoverage(h.db.pool, { scanId: prScan })).toBe(0)
      await q(`DELETE FROM forge_alerts WHERE project_id = $1 AND alert_key = '3'`, [forgeProject])
      expect(await recordForgeAlertCoverage(h.db.pool, { scanId: scan })).toBe(0)
      const after = await q<{ coverage: { gaps: { kind: string }[] } }>('SELECT coverage FROM scans WHERE id = $1', [scan])
      expect(after[0]!.coverage.gaps.some(g => g.kind === 'forge-only')).toBe(false)
    })
  })
})
