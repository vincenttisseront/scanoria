// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// TLS, certificats et DNS (1.6.11, T8) contre un vrai PostgreSQL 16 : relevé du
// seul module sslyze, lecture DNS demandée une fois par heure au plus, dernière
// réponse rendue par la page, un message par seuil avant l'échéance.

import { copyFile, mkdir, mkdtemp, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { ingestModuleOutputs } from '../../server/findings/ingest'
import { renderEmail } from '../../server/notify/render'
import { certificatePass, requestDns } from '../../server/online/tls'

const RECORDED = new URL('../../../modules/sslyze/tests/recorded.sarif', import.meta.url)
const DAY = 86_400_000

describe.skipIf(!DATABASE_URL)('TLS, certificats et DNS (PostgreSQL)', () => {
  let h: Harness
  let viewer: Client
  let dir: string
  let project: string
  let target: string
  const q = (sql: string, p: unknown[] = []) => h.db.pool.query(sql, p)
  const page = async () => (await h.call(`/api/applications/${target}`, { client: viewer })).data

  async function scan(moduleId: string): Promise<string> {
    const id = (await q(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at, verdict, dast_target_id, dast_mode)
      VALUES ($1, (SELECT COALESCE(max(number), 0) + 1 FROM scans), 'dast', 50, 'main', (SELECT id FROM profiles WHERE slug = 'dast'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done', now(), 'passed', $2, 'passive') RETURNING id::text`, [project, target])).rows[0].id as string
    await q(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1.0.0', 'running')`, [id, moduleId])
    expect((await ingestModuleOutputs(h.db.pool, { scanId: id, moduleId, resultDir: dir, outputs: { sarif: 'tls.sarif' }, categories: ['dast'] })).errors).toEqual([])
    return id
  }

  beforeAll(async () => {
    h = await startHarness('tls')
    viewer = await h.login('tls-viewer', 'viewer')
    dir = await mkdtemp(join(tmpdir(), 'scanoria-tls-'))
    await mkdir(join(dir, 'requests/incoming'), { recursive: true })
    await mkdir(join(dir, 'requests/tmp'), { recursive: true })
    await copyFile(RECORDED, join(dir, 'tls.sarif'))
    project = (await q(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('portail', 'Portail', 'archive',
      (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`)).rows[0].id as string
    target = (await q(`INSERT INTO dast_targets (name, url, owner, attestation, attested_by, project_id, addresses, state)
      VALUES ('portail', 'https://portail.exemple.test/', 'Équipe', 'Autorisé par le propriétaire.', (SELECT min(id) FROM users), $1, '{192.0.2.10}'::inet[], 'active') RETURNING id::text`, [project])).rows[0].id as string
  }, 60_000)
  afterAll(async () => {
    await h?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('relevé du seul module sslyze, rendu par la page', async () => {
    expect(await page()).toMatchObject({ tls: null, dns: null, ready: [] })
    await scan('zap')
    expect((await page()).tls).toBeNull()
    const id = await scan('sslyze')
    expect((await page()).tls).toMatchObject({ https: true, scan_id: id, certificate: { self_signed: true, names: ['192.0.2.10'] } })
    const { rows } = await q(`SELECT rule_id, severity FROM findings WHERE rule_id LIKE 'sslyze/%'`)
    expect(rows.map(r => `${r.rule_id} ${r.severity}`)).toEqual(expect.arrayContaining(['sslyze/certificate-self-signed low', 'sslyze/certificate-expiring low']))
  })

  it('lecture DNS : demandée une fois par heure, dernière réponse lisible rendue', async () => {
    const requests = join(dir, 'requests')
    expect(await requestDns(h.db.pool, requests, target)).toBe(true)
    expect(await requestDns(h.db.pool, requests, target)).toBe(false)
    expect(await readdir(join(requests, 'incoming'))).toHaveLength(1)
    expect(await requestDns(h.db.pool, requests, target, new Date(Date.now() + 2 * 3_600_000))).toBe(true)
    expect((await page()).dns).toBeNull()
    const output = { target_id: target, host: 'portail.exemple.test', checked_at: '2026-12-25T10:00:00Z', literal: false, cname: [], ipv4: ['192.0.2.10'], ipv6: [], caa: null, pinned: ['192.0.2.10'] }
    await q(`UPDATE helper_requests SET status = 'ok', output = $1, finished_at = now() WHERE type = 'check-dast-dns' AND created_at < now() + interval '1 hour'`, [output])
    expect((await page()).dns).toMatchObject({ literal: false, ipv4: ['192.0.2.10'], caa: null })
    await q(`UPDATE helper_requests SET output = '{"literal": 5}' WHERE type = 'check-dast-dns'`)
    expect((await page()).dns).toBeNull()
  })

  it('échéance : un message par seuil, plus rien après un renouvellement', async () => {
    const channel = (await q(`INSERT INTO notification_channels (kind, name, config) VALUES ('smtp', 'Tout', '{"host":"smtp.exemple.test","port":587,"security":"starttls","allow_insecure":false,"from":"scanoria@exemple.test","to":["equipe@exemple.test"],"username":null,"ca_pem":null,"locale":"fr"}') RETURNING id::text`)).rows[0].id as string
    await q(`INSERT INTO notification_subscriptions (channel_id, event, created_at) VALUES ($1, 'online.changed', now() - interval '1 year')`, [channel])
    const until = Date.parse('2027-06-01T00:00:00Z')
    const expires = (iso: string) => q(`UPDATE dast_facts SET data = jsonb_set(data, '{certificate,expires_at}', to_jsonb($1::text)) WHERE kind = 'tls'`, [iso])
    await expires(new Date(until).toISOString())
    const sent = async (days: number) => {
      await certificatePass(h.db.pool, new Date(until - days * DAY))
      return (await q('SELECT count(*)::int AS n FROM notification_deliveries')).rows[0].n as number
    }
    expect([await sent(31), await sent(30), await sent(12), await sent(7), await sent(1), await sent(-1), await sent(-2)]).toEqual([0, 1, 1, 2, 2, 3, 3])
    const { data } = (await q('SELECT data FROM notification_deliveries LIMIT 1')).rows[0]
    const mail = JSON.stringify(renderEmail('online.changed', [data], { locale: 'fr', consoleUrl: 'https://analyse.exemple.test' } as never))
    expect(mail).toContain('2027-06-01')
    expect(mail).toContain('?tab=checks')
    await expires('2028-06-01T00:00:00Z')
    expect(await sent(-3)).toBe(3)
    await q(`UPDATE dast_targets SET state = 'suspended'`)
    await expires('2027-07-01T00:00:00Z')
    expect(await sent(-3)).toBe(3)
  })
})
