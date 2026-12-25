// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Surveillance des applications en ligne (1.6.2, T2) contre un vrai PostgreSQL
// 16 : quelles applications partent et quand, un test à la fois, toujours en
// lecture seule ; écarts outil par outil, sans jamais dire disparu ce qu'une
// protection cache ; un seul message, seulement s'il y a du nouveau.

import { createHash } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { ingestModuleOutputs } from '../../server/findings/ingest'
import { notifyScan } from '../../server/notify/scan'
import { monitorPass } from '../../server/online/monitor'
import { enqueueScan } from '../../server/scans/enqueue'
import type { EnqueueScan } from '../../server/projects/schedule'
import type { DastLaunchModule } from '../../shared/dast'
import type { Monitoring, OnlineChanges } from '../../shared/online'

const DAY = 86_400_000
const TOOLS = async () => [{ id: 'nuclei', name: 'Nuclei', ai: false, constraints: null }] as DastLaunchModule[]
/** 25 décembre 2026, 2 h du matin, heure locale du processus. */
const NIGHT = new Date(2026, 11, 25, 2, 0, 0)

describe.skipIf(!DATABASE_URL)('surveillance des applications en ligne (PostgreSQL)', () => {
  let h: Harness
  let viewer: Client
  let operator: Client
  let dir: string
  let project: string
  let number = 0
  const q = (sql: string, p: unknown[] = []) => h.db.pool.query(sql, p)

  async function addTarget(name: string, extra = ''): Promise<string> {
    const id = (await q(`INSERT INTO dast_targets (name, url, owner, attestation, attested_by, project_id, addresses, state)
      VALUES ($1, 'https://' || $1 || '.exemple.test/', 'Équipe', 'Autorisé par le propriétaire.', (SELECT min(id) FROM users), $2, '{192.0.2.10}'::inet[], 'active') RETURNING id::text`, [name, project])).rows[0].id as string
    if (extra) await q(`UPDATE dast_targets SET ${extra} WHERE id = $1`, [id])
    return id
  }
  /** Test terminé d'une cible, avec l'accès et les règles vues par chaque outil. */
  async function test(target: string, daysAgo: number, tools: Record<string, { state: string, rules?: string[], session?: object }>, monitored = true): Promise<string> {
    const id = (await q(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, queued_at, finished_at, verdict, dast_target_id, dast_mode)
      VALUES ($1, $2, 'dast', 50, 'main', (SELECT id FROM profiles WHERE slug = 'dast'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done',
              now() - make_interval(days => $3), now() - make_interval(days => $3), 'passed', $4, 'passive') RETURNING id::text`, [project, ++number, daysAgo, target])).rows[0].id as string
    if (monitored) await q('INSERT INTO dast_monitor_runs (scan_id, target_id) VALUES ($1, $2)', [id, target])
    for (const [moduleId, t] of Object.entries(tools)) {
      const rules = (t.rules ?? []).map(r => ({ id: r, properties: { severity: r.startsWith('info') ? 'info' : 'medium' } }))
      const down = ['blocked', 'degraded', 'unreachable'].includes(t.state)
      await writeFile(join(dir, 'out.sarif'), JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: moduleId, rules } }, invocations: [{ executionSuccessful: !down }],
          results: rules.map(r => ({ ruleId: r.id, message: { text: `constat ${r.id}` }, properties: { url: 'https://portail.exemple.test/' }, partialFingerprints: { 'scanoriaDast/v1': createHash('sha256').update(r.id).digest('hex').slice(0, 32) } })),
          properties: { scanoria: { wrapper: '1.1.0', truncated: false, access: { state: t.state, ...(t.session ? { session: t.session } : {}) } } },
        }],
      }))
      await q(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1.0.0', 'running')`, [id, moduleId])
      const res = await ingestModuleOutputs(h.db.pool, { scanId: id, moduleId, resultDir: dir, outputs: { sarif: 'out.sarif' }, categories: ['dast'] })
      await q(`UPDATE scan_modules SET status = $3 WHERE scan_id = $1 AND module_id = $2`, [id, moduleId, res.errors.length ? 'invalid-output' : 'ok'])
    }
    return id
  }
  const changes = async (target: string, scanId: string) => (await h.call(`/api/applications/${target}/changes?scan_id=${scanId}`, { client: viewer })).data as OnlineChanges
  const put = (target: string, json: unknown, client = operator) => h.call(`/api/applications/${target}/monitoring`, { method: 'PUT', client, json })
  const monitoring = async (target: string) => (await h.call(`/api/applications/${target}`, { client: viewer })).data.monitoring as Monitoring

  beforeAll(async () => {
    h = await startHarness('surveillance')
    viewer = await h.login('mon-viewer', 'viewer')
    operator = await h.login('mon-operator', 'operator')
    dir = await mkdtemp(join(tmpdir(), 'scanoria-surveillance-'))
    project = (await q(`INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id, default_branch) VALUES ('portail', 'Portail', 'git', 'https://forge.exemple.test/a/portail.git',
      (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'trunk') RETURNING id::text`)).rows[0].id as string
  }, 60_000)
  beforeEach(async () => {
    await q('DELETE FROM scans')
    await q('DELETE FROM dast_targets')
  })
  afterEach(() => vi.restoreAllMocks())
  afterAll(async () => {
    await h?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  describe('départ des tests', () => {
    it('application permanente : un vrai test, en lecture seule, sans demandeur, puis plus rien avant la semaine suivante', async () => {
      const t = await addTarget('portail', `mode = 'active', active_confirmed_by = (SELECT min(id) FROM users), active_confirmed_at = now()`)
      expect(await monitorPass(h.db.pool, NIGHT, enqueueScan as EnqueueScan, TOOLS)).toEqual({ enqueued: 1, errors: 0 })
      const { rows } = await q(`SELECT s.id::text, s.trigger, s.dast_mode, s.ref, s.requested_by, r.target_id::text FROM scans s JOIN dast_monitor_runs r ON r.scan_id = s.id`)
      expect(rows).toEqual([expect.objectContaining({ trigger: 'dast', dast_mode: 'passive', ref: 'trunk', requested_by: null, target_id: t })])
      await q(`UPDATE scans SET status = 'done', queued_at = $1`, [NIGHT.toISOString()])
      expect((await monitorPass(h.db.pool, new Date(NIGHT.getTime() + 6 * DAY), enqueueScan as EnqueueScan, TOOLS)).enqueued).toBe(0)
      expect((await monitorPass(h.db.pool, new Date(NIGHT.getTime() + 7 * DAY), enqueueScan as EnqueueScan, TOOLS)).enqueued).toBe(1)
    })

    it('hors plage, sans outil, recette, désactivée, suspendue, non résolue, sans projet : rien ne part', async () => {
      const enqueue = vi.fn()
      await addTarget('recette', `kind = 'ephemeral', expires_at = now() + interval '20 days'`)
      await addTarget('suspendue', `state = 'suspended'`)
      await addTarget('resolution', `addresses = '{}'`)
      await addTarget('libre', 'project_id = NULL')
      const off = await addTarget('arretee')
      expect((await put(off, { enabled: false, hour_from: 1, hour_to: 5 })).status).toBe(200)
      expect(await monitorPass(h.db.pool, NIGHT, enqueue, TOOLS)).toEqual({ enqueued: 0, errors: 0 })
      await addTarget('portail')
      expect((await monitorPass(h.db.pool, new Date(2026, 11, 25, 14), enqueue, TOOLS)).enqueued).toBe(0)
      expect((await monitorPass(h.db.pool, NIGHT, enqueue, async () => [])).enqueued).toBe(0)
      await q('UPDATE projects SET archived_at = now()')
      expect((await monitorPass(h.db.pool, NIGHT, enqueue, TOOLS)).enqueued).toBe(0)
      await q('UPDATE projects SET archived_at = NULL')
      expect(enqueue).not.toHaveBeenCalled()
    })

    it('une seule application à la fois ; un refus n\'empêche pas la suivante', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {})
      await addTarget('un')
      await addTarget('deux')
      await addTarget('plus-tard')
      await q(`INSERT INTO dast_monitoring (target_id, hour_from, hour_to) SELECT id, 20, 22 FROM dast_targets WHERE name = 'plus-tard'`)
      let calls = 0
      const enqueue: EnqueueScan = async (db, input) => {
        if (++calls === 1) throw new Error('E_REFUSED')
        return enqueueScan(h.db.pool, input)
      }
      expect(await monitorPass(h.db.pool, NIGHT, enqueue, TOOLS)).toEqual({ enqueued: 1, errors: 1 })
      expect((await monitorPass(h.db.pool, NIGHT, enqueue, TOOLS)).enqueued).toBe(0)
      expect(calls).toBe(2)
      // Refusée : réessayée une heure plus tard, pas à chaque passage.
      await q(`UPDATE scans SET status = 'done', queued_at = $1`, [NIGHT.toISOString()])
      expect((await monitorPass(h.db.pool, new Date(NIGHT.getTime() + 60_000), enqueue, TOOLS)).enqueued).toBe(0)
      expect((await monitorPass(h.db.pool, new Date(NIGHT.getTime() + 3_600_000), enqueue, TOOLS)).enqueued).toBe(1)
      expect((await q(`SELECT count(DISTINCT dast_target_id)::int AS n FROM scans`)).rows[0].n).toBe(2)
    })

    it('plage qui passe minuit ; application LLM d\'un projet « aucun envoi à l\'IA » jamais lancée, et c\'est dit', async () => {
      const enqueue = vi.fn().mockRejectedValue(new Error('non'))
      vi.spyOn(console, 'error').mockImplementation(() => {})
      const t = await addTarget('assistant', 'llm_app = true')
      await put(t, { enabled: true, hour_from: 22, hour_to: 3 })
      await q('UPDATE projects SET ai_opt_out = true')
      expect((await monitoring(t)).reason).toBe('no-send')
      await monitorPass(h.db.pool, NIGHT, enqueue, TOOLS)
      expect(enqueue).not.toHaveBeenCalled()
      await q('UPDATE projects SET ai_opt_out = false')
      await monitorPass(h.db.pool, new Date(2026, 11, 25, 12), enqueue, TOOLS)
      expect(enqueue).not.toHaveBeenCalled()
      await monitorPass(h.db.pool, NIGHT, enqueue, TOOLS)
      expect(enqueue).toHaveBeenCalledTimes(1)
    })
  })

  describe('réglage', () => {
    it('défauts, changement par un opérateur tracé dans l\'audit, prochain départ dans la plage', async () => {
      const t = await addTarget('portail')
      expect(await monitoring(t)).toMatchObject({ enabled: true, hour_from: 1, hour_to: 5, reason: null })
      const r = await put(t, { enabled: true, hour_from: 22, hour_to: 23 })
      expect(new Date(r.data.monitoring.next_at).getHours()).toBe(22)
      expect((await q(`SELECT details FROM audit_log WHERE action = 'dast.monitoring.update' AND target_id = $1`, [t])).rows[0].details)
        .toMatchObject({ hour_from: 22, previous: { hour_from: 1 } })
      await put(t, { enabled: false, hour_from: 22, hour_to: 23 })
      expect(await monitoring(t)).toMatchObject({ enabled: false, reason: 'disabled', next_at: null })
    })

    it('lecteur, valeur hors plage ou cible inconnue refusés ; recette, sans projet et suspendue : raison dite', async () => {
      const t = await addTarget('portail')
      const ok = { enabled: true, hour_from: 1, hour_to: 5 }
      expect((await put(t, ok, viewer)).status).toBe(403)
      expect((await put(t, { ...ok, hour_to: 24 })).status).toBe(400)
      expect((await put(crypto.randomUUID(), ok)).status).toBe(404)
      expect((await put('pas-un-id', ok)).status).toBe(404)
      expect((await monitoring(await addTarget('recette', `kind = 'ephemeral', expires_at = now() + interval '20 days'`))).reason).toBe('ephemeral')
      expect((await monitoring(await addTarget('libre', 'project_id = NULL'))).reason).toBe('no-project')
      expect((await monitoring(await addTarget('suspendue', `state = 'suspended'`))).reason).toBe('target-inactive')
    })
  })

  describe('écarts', () => {
    it('session du compte jamais revérifiée : aucun résultat dit disparu, vue partielle', async () => {
      const t = await addTarget('portail')
      await test(t, 14, { zap: { state: 'reached', rules: ['a', 'b'] } })
      const loose = await changes(t, await test(t, 7, { zap: { state: 'reached', rules: ['b'], session: { during: false, checks: 0 } } }))
      expect(loose).toMatchObject({ gone_total: 0, compared: [{ module_id: 'zap', complete: false }] })
      expect((await h.call(`/api/applications/${t}`, { client: viewer })).data.application.findings_partial).toBe(true)
      const held = await changes(t, await test(t, 1, { zap: { state: 'reached', rules: [], session: { during: true, checks: 9 } } }))
      expect(held).toMatchObject({ gone_total: 1, compared: [{ module_id: 'zap', complete: true }] })
    })

    it('comparé outil par outil au dernier test qui a atteint l\'application', async () => {
      const t = await addTarget('portail')
      const first = await test(t, 21, { zap: { state: 'reached', rules: ['a', 'b'] }, nuclei: { state: 'reached', rules: ['n1'] } })
      expect(await changes(t, first)).toMatchObject({ introduced_total: 0, compared: [], not_compared: [{ module_id: 'nuclei', reason: 'first-test' }, { module_id: 'zap', reason: 'first-test' }] })
      await test(t, 14, { zap: { state: 'blocked' }, nuclei: { state: 'reached', rules: ['n1'] } })
      const last = await test(t, 7, { zap: { state: 'reached', rules: ['b', 'c'] }, nuclei: { state: 'unreachable' } })
      const c = await changes(t, last)
      expect(c.introduced.map(f => f.rule_id)).toEqual(['c'])
      expect(c.gone.map(f => f.rule_id)).toEqual(['a'])
      expect(c.compared).toEqual([{ module_id: 'zap', previous_scan_id: first, complete: true }])
      expect(c.not_compared).toEqual([{ module_id: 'nuclei', reason: 'not-reached' }])
    })

    it('application en partie cachée : aucun résultat dit disparu ; faux positif ignoré', async () => {
      const t = await addTarget('portail')
      await test(t, 14, { zap: { state: 'reached', rules: ['a', 'b'] } })
      const last = await test(t, 7, { zap: { state: 'filtered', rules: ['b', 'c', 'd'] } })
      await q(`UPDATE findings SET status = 'false-positive' WHERE rule_id = 'd'`)
      const c = await changes(t, last)
      expect(c).toMatchObject({ gone_total: 0, introduced_total: 1, compared: [{ module_id: 'zap', complete: false }] })
      await q(`UPDATE findings SET status = 'new' WHERE rule_id = 'd'`)
    })

    it('page de connexion d\'abord, puis toute l\'application : rien n\'est dit apparu', async () => {
      const t = await addTarget('portail')
      await test(t, 14, { zap: { state: 'auth-required', rules: ['a'] } })
      const c = await changes(t, await test(t, 7, { zap: { state: 'reached', rules: ['a', 'b'] } }))
      expect(c).toMatchObject({ introduced_total: 0, not_compared: [{ module_id: 'zap', reason: 'first-test' }] })
    })

    it('test d\'une autre application, inconnu ou mal formé refusé', async () => {
      const t = await addTarget('portail')
      const other = await test(await addTarget('autre'), 1, {})
      for (const [id, status] of [[other, 404], [crypto.randomUUID(), 404], ['x', 400]] as const) {
        expect((await h.call(`/api/applications/${t}/changes?scan_id=${id}`, { client: viewer })).status).toBe(status)
      }
      expect((await h.call(`/api/applications/${t}/changes?scan_id=${other}`)).status).toBe(401)
    })
  })

  describe('messages', () => {
    let channel: string
    beforeEach(async () => {
      await q('DELETE FROM notification_deliveries')
      await q('DELETE FROM notification_channels')
      channel = (await q(`INSERT INTO notification_channels (kind, name, config) VALUES ('smtp', 'Tout', '{"host":"smtp.exemple.test","port":587,"security":"starttls","allow_insecure":false,"from":"scanoria@exemple.test","to":["equipe@exemple.test"],"username":null,"ca_pem":null,"locale":"fr"}') RETURNING id::text`)).rows[0].id as string
      for (const event of ['online.changed', 'scan.summary', 'gate.blocked', 'scan.failed']) {
        await q(`INSERT INTO notification_subscriptions (channel_id, event, created_at) VALUES ($1, $2, now() - interval '1 year')`, [channel, event])
      }
    })
    const sent = async (scanId: string) => {
      await notifyScan(h.db.pool, scanId)
      const { rows } = await q('SELECT event, data FROM notification_deliveries ORDER BY created_at')
      await q('DELETE FROM notification_deliveries')
      return rows as { event: string, data: { facts: Record<string, unknown>, items: unknown[], link: string } }[]
    }

    it('rien de neuf, ou seulement une information : silence ; nouveau résultat : un seul message', async () => {
      const t = await addTarget('portail')
      await test(t, 21, { zap: { state: 'reached', rules: ['a'] } })
      expect(await sent(await test(t, 14, { zap: { state: 'reached', rules: ['a', 'info-1'] } }))).toEqual([])
      const out = await sent(await test(t, 7, { zap: { state: 'reached', rules: ['a', 'b', 'info-1'] } }))
      expect(out.map(d => d.event)).toEqual(['online.changed'])
      expect(out[0]!.data).toMatchObject({ link: `/applications/${t}`, facts: { application: 'portail', online_new: 1, online_gone: 0 } })
    })

    it('accès perdu signalé une fois, pas chaque semaine, et jamais comme une panne d\'outil', async () => {
      const t = await addTarget('portail')
      await test(t, 21, { zap: { state: 'reached', rules: ['a'] } })
      const out = await sent(await test(t, 14, { zap: { state: 'blocked' } }))
      expect(out.map(d => [d.event, d.data.facts.online_access])).toEqual([['online.changed', 'blocked']])
      expect(await sent(await test(t, 7, { zap: { state: 'blocked' } }))).toEqual([])
    })

    it('un test lancé par une personne garde ses messages habituels', async () => {
      const t = await addTarget('portail')
      const out = await sent(await test(t, 1, { zap: { state: 'reached', rules: ['a'] } }, false))
      expect(out.map(d => d.event)).toContain('scan.summary')
      expect(out.map(d => d.event)).not.toContain('online.changed')
    })
  })
})
