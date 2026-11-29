// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// b42-live : tickets synchronisés (0.9, chantier B : H9, I26) contre un VRAI
// Forgejo, avec le compte de service à droits réduits de la console :
//   - un résultat confirmé par une personne crée un ticket dans la forge,
//     neutralisé (aucune mention, aucun HTML), avec le lien vers la console ;
//   - un résultat semblable (même règle, même fichier) est rattaché au même
//     ticket, avec un commentaire, sans second ticket ;
//   - le ticket fermé dans la forge (webhook « issues » signé, puis relecture
//     dans la forge) lance l'analyse de vérification ; l'appliance ne ferme ni
//     ne rouvre jamais le ticket ;
//   - un résultat corrigé ensuite est commenté une seule fois.
// Ignoré sans SCANORIA_TICKETS_FORGEJO_URL (lancé seulement par b42-live).

import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { createHttpsTransport, setForgeTransport } from '../../server/forges/http'
import { setConsoleUrl } from '../../server/forges/context'
import { createForge } from '../../server/projects/forges'
import { webhookSecret } from '../../server/forges/apps'
import { receiveWebhook } from '../../server/forges/webhook'
import { ticketsPass } from '../../server/tickets/sync'
import { projectTracker } from '../../server/tickets/trackers'

const FORGEJO = process.env.SCANORIA_TICKETS_FORGEJO_URL ?? ''
const CONSOLE = 'https://analyse.exemple.test'

describe.skipIf(!FORGEJO)('b42-live : tickets contre un vrai Forgejo', () => {
  type Json = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any -- réponses de l'API Forgejo lues librement
  const tokens = JSON.parse(readFileSync(process.env.SCANORIA_TICKETS_TOKENS ?? '/dev/null', 'utf8') || '{}') as Record<'admin' | 'bot', string>
  const ca = readFileSync(process.env.SCANORIA_TICKETS_CA ?? '/dev/null', 'utf8')
  const forgeHttps = createHttpsTransport({ ca, refuseAddress: () => false })
  let db: TestDatabase
  let dir: string
  let forgeId: string
  let projectId: string
  let human: number
  const actor = { type: 'system' as const }

  async function fj(token: string, method: string, path: string, body?: unknown): Promise<Json | Json[] | null> {
    const res = await forgeHttps(`${FORGEJO}/api/v1${path}`, {
      method,
      headers: { 'authorization': `token ${token}`, 'content-type': 'application/json', 'accept': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    const text = await res.text()
    if (!res.ok && res.status !== 404) throw new Error(`Forgejo ${method} ${path} : HTTP ${res.status} ${text.slice(0, 300)}`)
    return res.status === 404 ? null : text ? JSON.parse(text) as Json : {}
  }
  const issue = async (n: string | number) => (await fj(tokens.admin, 'GET', `/repos/equipe/app/issues/${n}`)) as Json
  const comments = async (n: string | number) => (await fj(tokens.admin, 'GET', `/repos/equipe/app/issues/${n}/comments`)) as Json[]
  const openIssues = async () => ((await fj(tokens.admin, 'GET', '/repos/equipe/app/issues?state=all&type=issues&limit=50')) as Json[])

  async function finding(p: { rule: string, path: string, message?: string }): Promise<string> {
    const id = (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, message, path, start_line, status)
       VALUES ($1, $2, 'semgrep', $3, 'sast', 'high', 'Injection SQL probable', $4, $5, 12, 'new') RETURNING id::text`,
      [projectId, randomBytes(32).toString('hex'), p.rule, p.message ?? null, p.path])).rows[0]!.id
    await db.pool.query(`UPDATE findings SET status = 'confirmed', status_by = $2, status_at = now() WHERE id = $1`, [id, human])
    return id
  }
  const ticketOf = async (fid: string) => (await db.pool.query<{ id: string, external_id: string, state: string, verify_scan_id: string | null, linked_by: string }>(
    `SELECT t.id::text, t.external_id, t.state, t.verify_scan_id::text, tf.linked_by FROM ticket_findings tf JOIN tickets t ON t.id = tf.ticket_id WHERE tf.finding_id = $1`, [fid])).rows[0]

  beforeAll(async () => {
    db = await createTestDatabase()
    dir = await mkdtemp(join(tmpdir(), 'scanoria-b42-'))
    process.env.NUXT_SECRET_KEY_FILE = join(dir, 'secret.key')
    process.env.NUXT_AI_ENDPOINT_FILE = join(dir, 'absent-ai.json')
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url,
      NUXT_UPLOADS_DIR: join(dir, 'uploads'),
      NUXT_CATALOG_INDEX_FILE: join(dir, 'absent-index.json'),
      NUXT_MODULES_STATE_FILE: join(dir, 'absent-state.json'),
    }))
    // Forge sur 127.0.0.1 derrière l'AC jetable : seule différence avec l'appliance.
    setForgeTransport(forgeHttps)
    setConsoleUrl(CONSOLE)
    human = Number((await createUser(db.pool, { username: 'alice-b42', role: 'operator', password: randomBytes(12).toString('hex') })).id)
    await fj(tokens.admin, 'POST', '/orgs', { username: 'equipe', visibility: 'private' })
    await fj(tokens.admin, 'POST', '/orgs/equipe/repos', { name: 'app', auto_init: true, default_branch: 'main', private: true })
    await fj(tokens.admin, 'PUT', '/repos/equipe/app/collaborators/scanoria-bot', { permission: 'write' })
    // Comme sur l'appliance : forge déclarée avec le jeton du compte de service, vérifié par la forge.
    forgeId = (await createForge(db.pool, { kind: 'forgejo', name: 'Forge b42', base_url: FORGEJO, token: tokens.bot, discovery: false }, actor)).forge.id
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, forge_id, repo_full_name, profile_id, gate_id, default_branch)
       VALUES ('app', 'App', 'git', $1, $2, 'equipe/app', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'main')
       RETURNING id::text`, [`${FORGEJO}/equipe/app.git`, forgeId])).rows[0]!.id
    // Gestionnaire de la forge créé d'office avant les confirmations.
    await ticketsPass(db.pool)
  }, 60_000)

  afterAll(async () => {
    setForgeTransport()
    setConsoleUrl()
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    delete process.env.NUXT_AI_ENDPOINT_FILE
    await db?.drop()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  let first: string

  it('la forge du projet est le gestionnaire par défaut, prêt', async () => {
    expect(await projectTracker(db.pool, projectId)).toMatchObject({ automatic: true, target: 'equipe/app', status: 'ok' })
  })

  it('résultat confirmé : un ticket créé dans la forge, neutralisé, avec le lien vers la console', async () => {
    first = await finding({ rule: 'python.sql-injection', path: 'app/db.py', message: 'Requête construite par concaténation @admin <img src=x>' })
    const report = await ticketsPass(db.pool)
    expect(report.created).toBe(1)
    const t = await ticketOf(first)
    expect(t).toMatchObject({ state: 'open', linked_by: 'created' })
    const remote = await issue(t!.external_id)
    expect(remote.state).toBe('open')
    expect(remote.user.login).toBe('scanoria-bot')
    expect(remote.body).toContain(`${CONSOLE}/findings?finding=${first}`)
    expect(remote.body).not.toMatch(/<img/i)
    expect(remote.body).not.toMatch(/(^|[^\u200B\u2060\\\w])@admin/)
    expect(remote.title).toContain('[high]')
    // Jamais deux tickets pour un résultat.
    await ticketsPass(db.pool)
    expect((await openIssues()).length).toBe(1)
  })

  it('résultat semblable : rattaché au même ticket, avec un commentaire', async () => {
    const second = await finding({ rule: 'python.sql-injection', path: 'app/db.py' })
    const report = await ticketsPass(db.pool)
    expect(report.linked).toBe(1)
    const t1 = await ticketOf(first)
    expect(await ticketOf(second)).toMatchObject({ id: t1!.id, linked_by: 'similar' })
    expect((await openIssues()).length).toBe(1)
    expect((await comments(t1!.external_id)).some(c => String(c.body).includes(second.slice(0, 8)))).toBe(true)
  })

  it('ticket fermé dans la forge : webhook signé, relecture, analyse de vérification ; jamais rouvert par l\'appliance', async () => {
    const t = await ticketOf(first)
    await fj(tokens.admin, 'PATCH', `/repos/equipe/app/issues/${t!.external_id}`, { state: 'closed' })
    const secret = (await webhookSecret(db.pool, forgeId))!
    const body = Buffer.from(JSON.stringify({ action: 'closed', number: Number(t!.external_id), issue: { number: Number(t!.external_id), state: 'closed' }, repository: { full_name: 'equipe/app' } }))
    const out = await receiveWebhook(db.pool, forgeId, {
      'x-forgejo-event': 'issues',
      'x-forgejo-delivery': randomUUID(),
      'x-forgejo-signature': createHmac('sha256', secret).update(body).digest('hex'),
    }, body)
    if (out.work) await out.work
    const closed = await ticketOf(first)
    expect(closed!.state).toBe('closed')
    expect(closed!.verify_scan_id).toBeTruthy()
    const scan = await db.pool.query('SELECT trigger, ref, status FROM scans WHERE id = $1', [closed!.verify_scan_id])
    expect(scan.rows[0]).toMatchObject({ trigger: 'schedule', ref: 'main', status: 'queued' })
    // L'analyse se termine et voit encore le premier résultat : commentaire, ticket laissé fermé.
    await db.pool.query(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [closed!.verify_scan_id])
    await db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, false)', [closed!.verify_scan_id, first])
    await ticketsPass(db.pool)
    await ticketsPass(db.pool)
    const still = (await comments(t!.external_id)).filter(c => /toujours|still/.test(String(c.body)))
    expect(still).toHaveLength(1)
    expect((await issue(t!.external_id)).state).toBe('closed')
  })

  it('résultat corrigé ensuite, ticket ouvert : commentaire une seule fois, ticket laissé ouvert', async () => {
    const other = await finding({ rule: 'python.path-traversal', path: 'app/files.py' })
    await ticketsPass(db.pool)
    const t = await ticketOf(other)
    expect(t).toMatchObject({ state: 'open', linked_by: 'created' })
    await db.pool.query(`UPDATE findings SET status = 'fixed', status_at = now() WHERE id = $1`, [other])
    await ticketsPass(db.pool)
    await ticketsPass(db.pool)
    const fixed = (await comments(t!.external_id)).filter(c => String(c.body).includes(other.slice(0, 8)))
    expect(fixed).toHaveLength(1)
    expect((await issue(t!.external_id)).state).toBe('open')
  })
})
