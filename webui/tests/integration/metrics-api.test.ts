// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10 (1.0 chantier D) contre un vrai PostgreSQL 16 :
// - GET /metrics : jeton de portée metrics (créé une fois, révoqué), réseau
//   d'administration déclaré, refus ailleurs, aucune donnée sensible ni
//   étiquette à forte cardinalité, format relu par un analyseur ;
// - canaux Mattermost, Teams, Matrix et syslog par l'API : secret chiffré
//   jamais relu, adresses interdites refusées ;
// - envoi par le notifier (transports enregistreurs) et flux du journal
//   d'audit vers syslog, avec reprise sans doublon après une coupure.

import { randomBytes } from 'node:crypto'
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { createApp, defineEventHandler, getHeader, toWebHandler } from 'h3'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import metricsRoute from '../../server/routes/metrics.get'
import { clearMetricsCache } from '../../server/metrics/collect'
import { badMetricsTokenLimiter } from '../../server/metrics/tokens'
import { notify } from '../../server/notify/index'
import { deliverDue, type SenderDeps } from '../../server/notify/sender'
import { auditStreamTick, cursorKey } from '../../server/notify/audit-syslog'
import type { HttpsCall, OutboundPolicy, SyslogTarget } from '../../server/notify/outbound'
import { writeAudit } from '../../server/utils/audit'

/** Analyseur indépendant du format texte 0.0.4 (lignes HELP, TYPE, échantillons). */
function parseExposition(text: string): Map<string, { type: string, samples: { labels: Record<string, string>, value: number }[] }> {
  const out = new Map<string, { type: string, samples: { labels: Record<string, string>, value: number }[] }>()
  expect(text.endsWith('\n')).toBe(true)
  for (const line of text.slice(0, -1).split('\n')) {
    let m = /^# HELP ([a-zA-Z_:][a-zA-Z0-9_:]*) .+$/.exec(line)
    if (m) continue
    m = /^# TYPE ([a-zA-Z_:][a-zA-Z0-9_:]*) (gauge|counter|untyped)$/.exec(line)
    if (m) {
      expect(out.has(m[1]!)).toBe(false)
      out.set(m[1]!, { type: m[2]!, samples: [] })
      continue
    }
    m = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{((?:[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\["\\n])*",?)*)\})? (-?[0-9.e+]+|NaN|[+-]Inf)$/.exec(line)
    expect(m, `ligne invalide : ${line}`).not.toBeNull()
    const fam = out.get(m![1]!)
    expect(fam, `échantillon sans TYPE : ${line}`).toBeDefined()
    const labels: Record<string, string> = {}
    for (const l of (m![2] ?? '').matchAll(/([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"/g)) labels[l[1]!] = l[2]!
    fam!.samples.push({ labels, value: Number(m![3]!.replace('+Inf', 'Infinity').replace('-Inf', '-Infinity')) })
  }
  return out
}

describe.skipIf(!DATABASE_URL)('supervision (J10, PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let operator: Client
  let metrics: (opts?: { ip?: string, token?: string }) => Promise<{ status: number, text: string, type: string | null }>
  const secretName = `Projet-Confidentiel-${randomBytes(4).toString('hex')}`
  const q = <T = Record<string, unknown>>(sql: string, p: unknown[] = []) => h.db.pool.query(sql, p).then(r => r.rows as T[])

  const writeState = async (adminNetworks: string[]) => {
    await writeFile(join(h.root, 'state.json'), JSON.stringify({
      version: 1, generated_at: new Date().toISOString(),
      appliance: { fqdn: 'analyse.exemple.test', version: '1.0.0' },
      helper: { busy: false, current: null, queue_length: 0 },
      update: { available: false },
      tls: { mode: 'internal', not_after: new Date(Date.now() + 40 * 86_400_000).toISOString(), ca_not_after: new Date(Date.now() + 3000 * 86_400_000).toISOString() },
      firewall: { loaded: true, admin_networks: adminNetworks },
      services: { 'nginx.service': 'active', 'scanoria-console.service': 'active', 'postgresql.service': 'failed' },
      disks: [{ mount: '/', size_mb: 40960, avail_mb: 20480 }],
      selftest: { status: 'pass', finished_at: new Date().toISOString() },
    }))
  }

  beforeAll(async () => {
    h = await startHarness('metrics')
    admin = await h.login('m-admin', 'admin')
    operator = await h.login('m-operator', 'operator')
    await writeState(['192.0.2.0/24'])
    await h.setModules({
      modules: [{ id: 'trivy', version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null }, { id: 'sonarqube', version: '1.0.0', type: 'service', status: 'failed', enabled: true, installed_at: null }],
      operations: [],
      feeds: [{ id: 'trivy-db', updated_at: new Date(Date.now() - 3600_000).toISOString(), size_mb: 50, status: 'ok' }],
    }, { version: 1, modules: [] })
    const project = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('confidentiel', $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`, [secretName]))[0]!.id
    await q(`INSERT INTO scans (project_id, number, ref, trigger, priority, profile_id, status, queued_at)
             VALUES ($1, 1, 'refs/heads/main', 'manual', 50, (SELECT id FROM profiles WHERE slug = 'rapide'), 'queued', now() - interval '30 seconds')`, [project]).catch(() => undefined)
    const app = createApp()
    // Appel en mémoire, sans socket : l'adresse cliente est celle que nginx poserait.
    app.use(defineEventHandler((event) => {
      event.context.clientAddress = getHeader(event, 'x-real-ip')
    }))
    app.use('/metrics', metricsRoute)
    const handler = toWebHandler(app)
    metrics = async (opts = {}) => {
      const headers = new Headers({ 'x-real-ip': opts.ip ?? '192.0.2.10' })
      if (opts.token) headers.set('authorization', `Bearer ${opts.token}`)
      const res = await handler(new Request('https://analyse.exemple.test/metrics', { headers }))
      return { status: res.status, text: await res.text(), type: res.headers.get('content-type') }
    }
  }, 60_000)

  afterAll(async () => {
    await h?.close()
  })

  beforeEach(() => {
    clearMetricsCache()
    badMetricsTokenLimiter.reset('203.0.113.5')
  })

  it('réseau d\'administration : servi sans jeton ; ailleurs : 401', async () => {
    const ok = await metrics()
    expect(ok.status).toBe(200)
    expect(ok.type).toBe('text/plain; version=0.0.4; charset=utf-8')
    const fams = parseExposition(ok.text)
    expect(fams.get('scanoria_up')?.samples[0]?.value).toBe(1)
    expect(fams.get('scanoria_service_up')?.samples).toContainEqual({ labels: { unit: 'postgresql.service' }, value: 0 })
    expect(fams.get('scanoria_module_up')?.samples).toContainEqual({ labels: { module: 'sonarqube', type: 'service' }, value: 0 })
    expect(fams.get('scanoria_feed_age_seconds')?.samples[0]?.value).toBeGreaterThanOrEqual(3600)
    expect(fams.get('scanoria_tls_certificate_days_remaining')?.samples).toContainEqual({ labels: { certificate: 'server' }, value: 39 })
    expect(fams.get('scanoria_projects')?.samples[0]?.value).toBe(1)
    expect(fams.get('scanoria_metrics_collect_errors')?.samples[0]?.value).toBe(0)
    for (const name of ['scanoria_findings_open', 'scanoria_backup_last_success_timestamp_seconds', 'scanoria_sessions_active', 'scanoria_ai_tasks', 'scanoria_dast_targets_active', 'scanoria_verdicts_24h', 'scanoria_disk_available_bytes']) {
      expect(fams.has(name), name).toBe(true)
    }
    const away = await metrics({ ip: '203.0.113.5' })
    expect(away.status).toBe(401)
    expect(away.text).not.toContain('scanoria_')
  })

  it('aucune donnée sensible ni étiquette à forte cardinalité', async () => {
    const { text } = await metrics()
    expect(text).not.toContain(secretName)
    expect(text).not.toContain('m-admin')
    expect(text).not.toContain('192.0.2')
    const labels = new Set<string>()
    for (const fam of parseExposition(text).values()) for (const s of fam.samples) for (const k of Object.keys(s.labels)) labels.add(k)
    expect([...labels].sort((a, b) => a.localeCompare(b))).toEqual(['certificate', 'feed', 'mode', 'module', 'mount', 'outcome', 'quantile', 'severity', 'source', 'status', 'type', 'unit', 'verdict', 'version'].filter(l => labels.has(l)))
    for (const l of labels) expect(['certificate', 'feed', 'mode', 'module', 'mount', 'outcome', 'quantile', 'severity', 'source', 'status', 'type', 'unit', 'verdict', 'version']).toContain(l)
  })

  it('jetons : administrateur seulement, valeur montrée une fois, empreinte seule gardée, révocation immédiate', async () => {
    expect((await h.call('/api/system/monitoring/tokens', { method: 'POST', client: operator, json: { name: 'prometheus' } })).status).toBe(403)
    const c = await h.call('/api/system/monitoring/tokens', { method: 'POST', client: admin, json: { name: 'prometheus', expires_in_days: 30 } })
    expect(c.status).toBe(201)
    const token = String(c.data.token)
    expect(token).toMatch(/^scm_[A-Za-z0-9]{40}$/)
    const list = await h.call('/api/system/monitoring', { client: admin })
    expect(list.status).toBe(200)
    expect(list.text).not.toContain(token)
    expect(list.text).not.toContain('token_hash')
    expect(list.data.prometheus_example).toContain('credentials_file')
    expect(list.data.metrics_url).toBe('https://analyse.exemple.test/metrics')
    const stored = JSON.stringify((await q(`SELECT value FROM appliance_settings WHERE key = 'metrics.tokens'`))[0])
    expect(stored).not.toContain(token)
    const away = await metrics({ ip: '203.0.113.5', token })
    expect(away.status).toBe(200)
    // Dernier caractère toujours changé : remplacé par « x » sans regarder, le
    // jeton restait valide une fois sur 62 et le test échouait au hasard.
    const altered = `${token.slice(0, -1)}${token.endsWith('x') ? 'y' : 'x'}`
    expect((await metrics({ ip: '203.0.113.5', token: altered })).status).toBe(401)
    expect((await h.call(`/api/system/monitoring/tokens/${String(c.data.id)}`, { method: 'DELETE', client: admin })).status).toBe(200)
    clearMetricsCache()
    expect((await metrics({ ip: '203.0.113.5', token })).status).toBe(401)
    const audit = await q<{ action: string }>(`SELECT action FROM audit_log WHERE action LIKE 'metrics.%' ORDER BY id`)
    expect(audit.map(a => a.action)).toEqual(['metrics.token-create', 'metrics.token-revoke'])
  })

  it('accès par réseau d\'administration désactivable ; aucun réseau déclaré : jeton exigé', async () => {
    expect((await h.call('/api/system/monitoring', { method: 'PATCH', client: admin, json: { allow_admin_networks: false } })).status).toBe(200)
    expect((await metrics()).status).toBe(401)
    expect((await h.call('/api/system/monitoring', { method: 'PATCH', client: admin, json: { allow_admin_networks: true } })).status).toBe(200)
    expect((await metrics()).status).toBe(200)
    await writeState([])
    expect((await metrics()).status).toBe(401)
    await writeState(['0.0.0.0/0'])
    expect((await metrics({ ip: '203.0.113.9' })).status).toBe(401)
    await writeState(['192.0.2.0/24'])
  })

  it('jetons refusés limités par adresse', async () => {
    for (let i = 0; i < 30; i++) await metrics({ ip: '203.0.113.5', token: 'scm_mauvais' })
    expect((await metrics({ ip: '203.0.113.5', token: 'scm_mauvais' })).status).toBe(429)
  })

  // ---- canaux natifs ------------------------------------------------------------------

  const hookSecret = `https://chat.exemple.test/hooks/${randomBytes(12).toString('hex')}`
  const matrixToken = `syt_${randomBytes(16).toString('hex')}`
  const ids: Record<string, string> = {}

  it('canaux natifs : secret chiffré jamais relu, hôte seul visible', async () => {
    const mm = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'mattermost', name: 'Mattermost', url: hookSecret, config: { host: 'faux.exemple.test', channel: 'securite' } } })
    expect(mm.status).toBe(201)
    ids.mattermost = String(mm.data.id)
    const mx = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'matrix', name: 'Matrix', token: matrixToken, config: { homeserver: 'https://matrix.exemple.test', room_id: '!salon:exemple.test' } } })
    expect(mx.status).toBe(201)
    ids.matrix = String(mx.data.id)
    const sl = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'syslog', name: 'SIEM', config: { host: 'siem.exemple.test', audit: true } } })
    expect(sl.status).toBe(201)
    ids.syslog = String(sl.data.id)
    const list = await h.call('/api/notifications/channels', { client: admin })
    expect(list.text).not.toContain(hookSecret)
    expect(list.text).not.toContain(matrixToken)
    const mmView = (list.data.channels as { id: string, config: { host: string } }[]).find(c => c.id === ids.mattermost)!
    expect(mmView.config.host).toBe('chat.exemple.test')
    const raw = JSON.stringify(await q(`SELECT config FROM notification_channels`))
    expect(raw).not.toContain(hookSecret)
    expect(raw).not.toContain(matrixToken)
  })

  it('adresses interdites refusées : HTTP, bouclage, appliance, syslog en clair sans consentement', async () => {
    const post = (json: unknown) => h.call('/api/notifications/channels', { method: 'POST', client: admin, json })
    expect((await post({ kind: 'teams', name: 'T1', url: 'http://teams.exemple.test/x', config: {} })).status).toBe(400)
    const loop = await post({ kind: 'teams', name: 'T2', url: 'https://127.0.0.1/x', config: {} })
    expect(loop.status).toBe(409)
    expect(loop.data.data.reason).toBe('E_NOTIFY_ADDRESS_LOCAL')
    const self = await post({ kind: 'matrix', name: 'M2', token: matrixToken, config: { homeserver: 'https://dtrack.analyse.exemple.test', room_id: '!a:exemple.test' } })
    expect(self.data.data.reason).toBe('E_NOTIFY_ADDRESS_APPLIANCE')
    expect((await post({ kind: 'syslog', name: 'S2', config: { host: 'siem.exemple.test', transport: 'udp' } })).status).toBe(400)
    expect((await post({ kind: 'syslog', name: 'S3', config: { host: 'localhost', transport: 'tls' } })).data.data.reason).toBe('E_NOTIFY_ADDRESS_LOCAL')
    expect((await q(`SELECT count(*)::int AS n FROM credentials WHERE kind IN ('webhook-secret', 'matrix-token')`))[0]).toEqual({ n: 2 })
  })

  it('le notifier envoie par Mattermost, Matrix et syslog ; secrets déchiffrés au dernier moment', async () => {
    for (const id of Object.values(ids)) await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: id, events: ['appliance.alert'] } })
    const calls: HttpsCall[] = []
    const frames: { target: SyslogTarget, frames: string[] }[] = []
    const deps: SenderDeps = {
      sendEmail: async () => {},
      postWebhook: async () => 200,
      consoleUrl: async () => 'https://analyse.exemple.test',
      aiEnabled: async () => false,
      now: () => Date.now(),
      policy: async () => ({ fqdn: 'analyse.exemple.test' }),
      native: {
        sendHttps: async (c) => {
          calls.push(c)
          return 200
        },
        sendSyslogFrames: async (target, f) => {
          frames.push({ target, frames: f.map(x => x.toString('utf8')) })
          return { written: f.length, error: null }
        },
      },
    }
    expect(await notify(h.db.pool, { event: 'appliance.alert', dedupKey: 'appliance.alert:disk:test', data: { title: 'disk-low', link: '/system' } })).toBe(3)
    const r = await deliverDue(h.db.pool, deps)
    expect(r.sent).toBe(3)
    expect(calls.map(c => c.url).sort((a, b) => a.localeCompare(b))).toEqual([
      hookSecret,
      expect.stringMatching(/^https:\/\/matrix\.exemple\.test\/_matrix\/client\/v3\/rooms\/!salon%3Aexemple\.test\/send\/m\.room\.message\/scanoria-[0-9a-f-]{36}$/),
    ].sort((a, b) => String(a).localeCompare(String(b))))
    expect(calls.find(c => c.method === 'PUT')!.headers.authorization).toBe(`Bearer ${matrixToken}`)
    expect(frames).toHaveLength(1)
    expect(frames[0]!.target).toMatchObject({ host: 'siem.exemple.test', port: 6514, transport: 'tls' })
    expect(frames[0]!.frames[0]).toMatch(/^<131>1 \S+ analyse\.exemple\.test scanoria \d+ appliance\.alert \[scanoria@32473 /)
    const d = await q<{ data: unknown, status: string }>(`SELECT data, status FROM notification_deliveries WHERE event = 'appliance.alert'`)
    expect(d.every(x => x.status === 'sent' && x.data === null)).toBe(true)
  })

  it('journal d\'audit vers syslog : départ sans arriéré, reprise sans doublon après une coupure', async () => {
    const sent: number[] = []
    let failAfter: number | null = null
    const deps = {
      policy: async (): Promise<OutboundPolicy> => ({ fqdn: 'analyse.exemple.test' }),
      hostname: async () => 'analyse.exemple.test',
      settleSeconds: -1,
      send: async (_t: SyslogTarget, f: Buffer[]) => {
        let written = 0
        for (const x of f) {
          if (failAfter !== null && written >= failAfter) {
            const { TransportError } = await import('../../server/notify/outbound')
            return { written, error: new TransportError('E_SYSLOG_SEND', 'E_SYSLOG_SEND: network error (ECONNRESET)') }
          }
          sent.push(Number(/ id="(\d+)"/.exec(x.toString('utf8'))![1]))
          written += 1
        }
        return { written, error: null }
      },
    }
    // Premier passage : le curseur part de la dernière ligne, rien n'est déversé.
    expect((await auditStreamTick(h.db.pool, deps)).sent).toBe(0)
    const start = Number((await q<{ value: number }>(`SELECT value FROM appliance_settings WHERE key = $1`, [cursorKey(ids.syslog!)]))[0]!.value)
    for (let i = 0; i < 5; i++) await writeAudit(h.db.pool, { actor: { type: 'system' }, action: 'test.syslog-audit', outcome: i === 2 ? 'failure' : 'success', details: { i, password: 'jamais-transmis' } })
    failAfter = 2
    const p1 = await auditStreamTick(h.db.pool, deps)
    expect(p1).toMatchObject({ sent: 2, errors: 1 })
    expect((await q<{ last_error: string }>(`SELECT last_error FROM notification_channels WHERE id = $1`, [ids.syslog]))[0]!.last_error).toMatch(/^audit: E_SYSLOG_SEND/)
    failAfter = null
    const p2 = await auditStreamTick(h.db.pool, deps)
    expect(p2.errors).toBe(0)
    const expected = (await q<{ id: string }>(`SELECT id::text FROM audit_log WHERE id > $1 ORDER BY id`, [start])).map(r => Number(r.id))
    expect(sent).toEqual(expected)
    expect(new Set(sent).size).toBe(sent.length)
    expect((await q<{ last_error: string | null }>(`SELECT last_error FROM notification_channels WHERE id = $1`, [ids.syslog]))[0]!.last_error).toBeNull()
    // Option retirée : le curseur est oublié.
    const ch = (await h.call('/api/notifications/channels', { client: admin })).data.channels.find((c: { id: string }) => c.id === ids.syslog)
    expect((await h.call(`/api/notifications/channels/${ids.syslog}`, { method: 'PATCH', client: admin, json: { config: { ...ch.config, audit: false } } })).status).toBe(200)
    expect(await q(`SELECT 1 FROM appliance_settings WHERE key = $1`, [cursorKey(ids.syslog!)])).toEqual([])
  })

  it('remplacement de l\'adresse et du jeton ; champ inadapté refusé', async () => {
    const other = `https://chat2.exemple.test/hooks/${randomBytes(8).toString('hex')}`
    expect((await h.call(`/api/notifications/channels/${ids.mattermost}`, { method: 'PATCH', client: admin, json: { url: other } })).status).toBe(200)
    const view = (await h.call('/api/notifications/channels', { client: admin })).data.channels.find((c: { id: string }) => c.id === ids.mattermost)
    expect(view.config.host).toBe('chat2.exemple.test')
    expect((await h.call(`/api/notifications/channels/${ids.matrix}`, { method: 'PATCH', client: admin, json: { url: other } })).status).toBe(400)
    expect((await h.call(`/api/notifications/channels/${ids.matrix}`, { method: 'PATCH', client: admin, json: { token: `syt_${randomBytes(8).toString('hex')}` } })).status).toBe(200)
    expect((await h.call(`/api/notifications/channels/${ids.mattermost}`, { method: 'PATCH', client: admin, json: { url: 'https://localhost/hooks/x' } })).data.data.reason).toBe('E_NOTIFY_ADDRESS_LOCAL')
  })
})
