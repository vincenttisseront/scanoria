// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Tickets synchronisés (0.9, chantier B : H9, I26) contre PostgreSQL et des
// gestionnaires en mémoire : création à la confirmation d'une personne, jamais
// deux tickets pour un résultat (même en course), jamais fermés par
// l'appliance, rattachement d'un résultat semblable, adoption d'un ticket
// déjà créé (repère), droit manquant signalé une fois, fermeture → analyse de
// vérification, résultat corrigé commenté une fois, Jira par une fausse API.

import { randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { fakeToken } from '../helpers/fake-forge'
import { installFakeTickets, type FakeTickets } from '../helpers/fake-tickets'
import { loadConfig, setConfig } from '../../server/utils/config'
import { encryptSecret } from '../../server/utils/secrets'
import { hashPassword } from '../../server/utils/password'
import { setForgeRetryDelays, setForgeTransport } from '../../server/forges/http'
import { setConsoleUrl } from '../../server/forges/context'
import { ensureTicket } from '../../server/tickets/ensure'
import { handleIssueEvent, ticketsPass } from '../../server/tickets/sync'
import { checkTracker, createJiraTracker, deleteTracker, projectTracker, setProjectTicketSettings } from '../../server/tickets/trackers'
import { findingMarker } from '../../server/tickets/render'
import { clearConnectorCache } from '../../server/ai/enqueue'

const FORGE = 'forge.exemple.test'
const JIRA = 'jira.exemple.test'
const CONSOLE = 'https://analyse.exemple.test'

describe.skipIf(!DATABASE_URL)('tickets synchronisés (PostgreSQL réel)', () => {
  let db: TestDatabase
  let dir: string
  let fake: FakeTickets
  let forgeId: string
  let projectId: string
  let human: string
  let bot: string
  const actor = { type: 'system' as const }

  async function finding(p: { severity?: string, path?: string, rule?: string, tool?: string, fp?: string, secret?: boolean } = {}): Promise<string> {
    const r = await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, message, path, start_line, secret_type, status)
       VALUES ($1, $2, $3, $4, $5, $6, 'Problème trouvé', 'Message de l''outil @admin #3', $7, 4, $8, 'new') RETURNING id::text`,
      [projectId, p.fp ?? randomBytes(32).toString('hex'), p.tool ?? 'semgrep', p.rule ?? `regle-${randomBytes(3).toString('hex')}`,
        p.secret ? 'secrets' : 'sast', p.severity ?? 'high', p.path ?? 'src/a.ts', p.secret ? 'generic' : null])
    return r.rows[0]!.id
  }
  const confirm = (id: string, by = human) => db.pool.query(`UPDATE findings SET status = 'confirmed', status_by = $2, status_at = now() WHERE id = $1`, [id, by])
  const issues = () => fake.issues.get('equipe/app') ?? []
  const ticketOf = async (fid: string) => (await db.pool.query<{ id: string, external_id: string, state: string, verify_scan_id: string | null, ai_drafted: boolean, linked_by: string }>(
    `SELECT t.id::text, t.external_id, t.state, t.verify_scan_id::text, t.ai_drafted, tf.linked_by FROM ticket_findings tf JOIN tickets t ON t.id = tf.ticket_id WHERE tf.finding_id = $1`, [fid])).rows[0]
  const stateWrites = () => fake.calls.filter(c => c.method !== 'GET' && c.body && ('state' in c.body || 'transition' in c.body))

  async function setConnector(on: boolean) {
    await writeFile(join(dir, 'ai.json'), JSON.stringify(on
      ? { version: 1, enabled: true, url: 'https://ollama.exemple.test:11434', scheme: 'https', host: 'ollama.exemple.test', port: 11434,
          addresses: ['192.0.2.10'], insecure: false, token: false, ca: false, literal: false, pinned_at: '2026-11-24T09:00:00Z' }
      : { version: 1, enabled: false }))
    clearConnectorCache()
  }
  const aiTask = async (fid: string) => (await db.pool.query<{ id: string, status: string }>(
    `SELECT id::text, status FROM ai_tasks WHERE kind = 'draft-ticket' AND subject_type = 'ticket' AND subject_id = $1`, [fid])).rows[0]

  beforeAll(async () => {
    db = await createTestDatabase()
    dir = await mkdtemp(join(tmpdir(), 'scanoria-tickets-'))
    process.env.NUXT_SECRET_KEY_FILE = join(dir, 'secret.key')
    process.env.NUXT_AI_ENDPOINT_FILE = join(dir, 'ai.json')
    await setConnector(false)
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url,
      NUXT_UPLOADS_DIR: join(dir, 'uploads'),
      NUXT_CATALOG_INDEX_FILE: join(dir, 'absent-index.json'),
      NUXT_MODULES_STATE_FILE: join(dir, 'absent-state.json'),
    }))
    setConsoleUrl(CONSOLE)
    setForgeRetryDelays([1, 1])
    fake = installFakeTickets(FORGE, JIRA)
    const cred = await encryptSecret(db.pool, { kind: 'token', value: fakeToken() })
    forgeId = (await db.pool.query<{ id: string }>(
      `INSERT INTO forges (kind, name, base_url, credential_id) VALUES ('forgejo', 'Forge', $1, $2) RETURNING id::text`, [`https://${FORGE}`, cred])).rows[0]!.id
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, forge_id, repo_full_name, profile_id, gate_id, default_branch)
       VALUES ('app', 'App', 'git', $1, $2, 'equipe/app', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'main')
       RETURNING id::text`, [`https://${FORGE}/equipe/app.git`, forgeId])).rows[0]!.id
    const hash = await hashPassword('x-long-password-for-tests')
    human = (await db.pool.query<{ id: string }>(`INSERT INTO users (username, role, password_hash) VALUES ('alice', 'operator', $1) RETURNING id::text`, [hash])).rows[0]!.id
    bot = (await db.pool.query<{ id: string }>(`INSERT INTO users (username, role, kind, password_hash) VALUES ('robot', 'operator', 'bot', $1) RETURNING id::text`, [hash])).rows[0]!.id
    // Gestionnaire de la forge créé d'office, avant toute confirmation.
    await ticketsPass(db.pool)
  })

  afterAll(async () => {
    setForgeTransport()
    setConsoleUrl()
    setForgeRetryDelays()
    delete process.env.NUXT_SECRET_KEY_FILE
    delete process.env.NUXT_AI_ENDPOINT_FILE
    clearConnectorCache()
    await db?.drop()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('la forge du projet est choisie d\'office', async () => {
    const pt = await projectTracker(db.pool, projectId)
    expect(pt).toMatchObject({ automatic: true, target: 'equipe/app', status: 'ok', minSeverity: 'high' })
  })

  it('confirmé par une personne : un ticket neutralisé, au gabarit standard sans connecteur IA', async () => {
    const fid = await finding()
    await confirm(fid)
    const report = await ticketsPass(db.pool)
    expect(report.created).toBe(1)
    const t = await ticketOf(fid)
    expect(t).toMatchObject({ state: 'open', ai_drafted: false, linked_by: 'created' })
    const issue = issues().find(i => String(i.number) === t!.external_id)!
    expect(issue.body).toContain(`${CONSOLE}/findings?finding=${fid}`)
    expect(issue.body).not.toMatch(/(^|[^⁠\\])@admin/)
    expect(issue.body).toContain('scnf')
    // Passe suivante : rien de plus.
    expect((await ticketsPass(db.pool)).created).toBe(0)
    expect(stateWrites()).toEqual([])
  })

  it('jamais deux tickets pour un résultat, même en course', async () => {
    const fid = await finding()
    await confirm(fid)
    const before = issues().length
    fake.createDelayMs = 50
    const outs = await Promise.all(Array.from({ length: 5 }, () => ensureTicket(db.pool, fid)))
    fake.createDelayMs = 0
    expect(outs.filter(o => o.status === 'created')).toHaveLength(1)
    expect(issues().length).toBe(before + 1)
    expect((await ensureTicket(db.pool, fid)).status).toBe('exists')
    const n = await db.pool.query('SELECT count(*)::int AS n FROM ticket_findings WHERE finding_id = $1', [fid])
    expect(n.rows[0].n).toBe(1)
  })

  it('jamais pour un faux positif, un accepté, un compte non humain ou sous le seuil', async () => {
    const fp = await finding()
    await db.pool.query(`UPDATE findings SET status = 'false-positive', status_by = $2, status_at = now() WHERE id = $1`, [fp, human])
    const accepted = await finding()
    await db.pool.query(`UPDATE findings SET status = 'accepted', status_until = current_date + 30, status_reason = 'Risque accepté', status_by = $2, status_at = now() WHERE id = $1`, [accepted, human])
    const byBot = await finding()
    await confirm(byBot, bot)
    const low = await finding({ severity: 'low' })
    await confirm(low)
    await ticketsPass(db.pool)
    for (const id of [fp, accepted, byBot, low]) expect(await ticketOf(id)).toBeUndefined()
    expect(await ensureTicket(db.pool, fp, { manual: true })).toEqual({ status: 'skipped', reason: 'not-confirmed' })
    expect(await ensureTicket(db.pool, byBot)).toEqual({ status: 'skipped', reason: 'not-human' })
    expect(await ensureTicket(db.pool, low)).toEqual({ status: 'skipped', reason: 'below-threshold' })
    // Une personne peut créer à la main sous le seuil.
    expect((await ensureTicket(db.pool, low, { manual: true })).status).toBe('created')
  })

  it('résultat semblable (même règle, même fichier) : rattaché avec un commentaire', async () => {
    const a = await finding({ rule: 'sql-injection', path: 'src/db.ts' })
    await confirm(a)
    await ticketsPass(db.pool)
    const ta = await ticketOf(a)
    const b = await finding({ rule: 'sql-injection', path: 'src/db.ts' })
    await confirm(b)
    const before = issues().length
    await ticketsPass(db.pool)
    const tb = await ticketOf(b)
    expect(tb).toMatchObject({ id: ta!.id, linked_by: 'similar' })
    expect(issues().length).toBe(before)
    expect(issues().find(i => String(i.number) === ta!.external_id)!.comments.at(-1)).toContain(b.slice(0, 8))
  })

  it('repère recopié dans un ticket d\'un tiers : jamais adopté, l\'appliance crée le sien', async () => {
    const fp = randomBytes(32).toString('hex')
    const fid = await finding({ fp })
    issues().push({ number: issues().length + 1, title: 'Créé par un tiers', body: `Référence Scanoria : ${findingMarker(fp)}`, state: 'open', assignees: [], comments: [] })
    const planted = issues().length
    await confirm(fid)
    await ticketsPass(db.pool)
    expect((await ticketOf(fid))!.external_id).toBe(String(planted + 1))
    expect(issues().length).toBe(planted + 1)
  })

  it('ticket introuvable (404 : supprimé ou accès retiré) : jamais tenu pour fermé, aucune analyse', async () => {
    const fid = await finding()
    await confirm(fid)
    await ticketsPass(db.pool)
    const t = await ticketOf(fid)
    const list = issues()
    list.splice(list.findIndex(i => String(i.number) === t!.external_id), 1, { number: -1, title: '', body: '', state: 'open', assignees: [], comments: [] })
    await db.pool.query(`UPDATE tickets SET last_synced_at = now() - interval '1 day' WHERE id = $1`, [t!.id])
    const scans = await db.pool.query('SELECT count(*)::int AS n FROM scans')
    await ticketsPass(db.pool)
    expect((await ticketOf(fid))!.state).toBe('open')
    expect((await db.pool.query('SELECT count(*)::int AS n FROM scans')).rows[0].n).toBe(scans.rows[0].n)
    // Le ticket a bien été relu (la file ne se bloque pas sur lui).
    const synced = await db.pool.query(`SELECT last_synced_at > now() - interval '1 minute' AS fresh FROM tickets WHERE id = $1`, [t!.id])
    expect(synced.rows[0].fresh).toBe(true)
  })

  it('secret : jamais la valeur, ni le message de l\'outil', async () => {
    const fid = await finding({ secret: true, tool: 'gitleaks' })
    const value = ['sk', 'live', randomBytes(12).toString('hex')].join('_')
    await db.pool.query('UPDATE findings SET message = $2, title = $3 WHERE id = $1', [fid, `clé=${value}`, `Secret ${value}`])
    await confirm(fid)
    await ticketsPass(db.pool)
    const t = await ticketOf(fid)
    const issue = issues().find(i => String(i.number) === t!.external_id)!
    expect(issue.body).not.toContain(value)
    expect(issue.title).not.toContain(value)
  })

  it('fermé dans la forge : analyse de vérification, puis « toujours présent » une fois', async () => {
    const fid = await finding()
    await confirm(fid)
    await ticketsPass(db.pool)
    const t = await ticketOf(fid)
    const issue = issues().find(i => String(i.number) === t!.external_id)!
    issue.state = 'closed'
    // Webhook « issues » : le ticket est relu dans la forge, pas cru sur parole.
    expect(await handleIssueEvent(db.pool, forgeId, 'equipe/app', { action: 'closed', issue: { number: Number(t!.external_id), state: 'closed' } })).toBe('ok')
    const closed = await ticketOf(fid)
    expect(closed!.state).toBe('closed')
    expect(closed!.verify_scan_id).toBeTruthy()
    const scan = await db.pool.query('SELECT trigger, ref FROM scans WHERE id = $1', [closed!.verify_scan_id])
    expect(scan.rows[0]).toMatchObject({ trigger: 'schedule', ref: 'main' })
    // L'analyse se termine et voit encore le résultat.
    await db.pool.query(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [closed!.verify_scan_id])
    await db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, false)', [closed!.verify_scan_id, fid])
    await ticketsPass(db.pool)
    await ticketsPass(db.pool)
    expect(issue.comments.filter(c => /toujours|still/.test(c))).toHaveLength(1)
    expect(issue.state).toBe('closed')
    expect(stateWrites()).toEqual([])
  })

  it('résultat corrigé par une analyse : commentaire une fois, ticket laissé ouvert', async () => {
    const fid = await finding()
    await confirm(fid)
    await ticketsPass(db.pool)
    const t = await ticketOf(fid)
    await db.pool.query(`UPDATE findings SET status = 'fixed', status_at = now() WHERE id = $1`, [fid])
    await ticketsPass(db.pool)
    await ticketsPass(db.pool)
    const issue = issues().find(i => String(i.number) === t!.external_id)!
    expect(issue.comments.filter(c => c.includes(fid.slice(0, 8)))).toHaveLength(1)
    expect(issue.state).toBe('open')
    expect(stateWrites()).toEqual([])
  })

  it('droit manquant : plus aucune écriture, signalé une seule fois, levé par la vérification', async () => {
    fake.writeStatus = 403
    const a = await finding()
    await confirm(a)
    const b = await finding()
    await confirm(b)
    await ticketsPass(db.pool)
    await ticketsPass(db.pool)
    const audits = await db.pool.query(`SELECT count(*)::int AS n FROM audit_log WHERE action = 'tickets.permission-missing'`)
    expect(audits.rows[0].n).toBe(1)
    const writes = fake.calls.filter(c => c.method === 'POST' && c.path.endsWith('/issues'))
    expect((await projectTracker(db.pool, projectId))!.status).toBe('missing-permission')
    fake.writeStatus = null
    await ticketsPass(db.pool)
    // Toujours bloqué tant qu'un administrateur n'a pas vérifié.
    expect(fake.calls.filter(c => c.method === 'POST' && c.path.endsWith('/issues'))).toHaveLength(writes.length)
    const tracker = (await projectTracker(db.pool, projectId))!.tracker!
    expect((await checkTracker(db.pool, tracker.id, actor)).ok).toBe(true)
    await ticketsPass(db.pool)
    expect(await ticketOf(a)).toBeTruthy()
    expect(await ticketOf(b)).toBeTruthy()
  })

  it('IA (I26) : rédaction attendue, puis ticket marqué « proposé par IA » ; sortie hors schéma → gabarit standard', async () => {
    await setConnector(true)
    try {
      const good = await finding()
      await confirm(good)
      expect(await ensureTicket(db.pool, good)).toEqual({ status: 'skipped', reason: 'waiting-ai' })
      const task = await aiTask(good)
      expect(task?.status).toBe('queued')
      await db.pool.query(`UPDATE ai_tasks SET status = 'done', finished_at = now(), model = 'qwen3:14b', model_digest = $2, output = $3 WHERE id = $1`,
        [task!.id, `sha256:${'a'.repeat(64)}`, JSON.stringify({ title: 'Requête SQL construite par concaténation', context: 'Contexte @admin', risk: 'Risque', fix: 'Correction' })])
      expect((await ensureTicket(db.pool, good)).status).toBe('created')
      const t = await ticketOf(good)
      expect(t!.ai_drafted).toBe(true)
      const issue = issues().find(i => String(i.number) === t!.external_id)!
      expect(issue.title).toContain('Requête SQL')
      expect(issue.body).toMatch(/IA/)
      expect(issue.body).toContain('qwen3')
      expect(issue.body).not.toMatch(/(^|[^\u2060\\])@admin/)

      const bad = await finding()
      await confirm(bad)
      await ensureTicket(db.pool, bad)
      await db.pool.query(`UPDATE ai_tasks SET status = 'done', finished_at = now(), model = 'qwen3:14b', model_digest = $2, output = $3 WHERE id = $1`,
        [(await aiTask(bad))!.id, `sha256:${'b'.repeat(64)}`, JSON.stringify({ title: 'x', extra: '<script>' })])
      expect((await ensureTicket(db.pool, bad)).status).toBe('created')
      expect((await ticketOf(bad))!.ai_drafted).toBe(false)

      // « Aucun envoi à l'IA » : gabarit standard tout de suite, aucune tâche.
      await db.pool.query('UPDATE projects SET ai_opt_out = true WHERE id = $1', [projectId])
      const optOut = await finding()
      await confirm(optOut)
      expect((await ensureTicket(db.pool, optOut)).status).toBe('created')
      expect(await aiTask(optOut)).toBeUndefined()
      expect((await ticketOf(optOut))!.ai_drafted).toBe(false)
    }
    finally {
      await db.pool.query('UPDATE projects SET ai_opt_out = false WHERE id = $1', [projectId])
      await setConnector(false)
    }
  })

  it('Jira choisi pour le projet : ticket créé par la fausse API, clé du projet', async () => {
    const jira = await createJiraTracker(db.pool, { name: 'Jira', base_url: `https://${JIRA}`, token: fakeToken() }, actor)
    await setProjectTicketSettings(db.pool, projectId, { tracker_id: jira.id, project_key: 'SEC', min_severity: 'medium' }, actor)
    expect((await projectTracker(db.pool, projectId))!.status).toBe('ok')
    const fid = await finding({ severity: 'medium' })
    await confirm(fid)
    await ticketsPass(db.pool)
    const t = await ticketOf(fid)
    expect(t!.external_id).toMatch(/^SEC-\d+$/)
    const issue = fake.jira.get(t!.external_id)!
    expect(issue.body).toContain('h4.')
    expect(issue.body).not.toMatch(/(^|[^\\])\{noformat\}x/)
    issue.state = 'closed'
    await db.pool.query(`UPDATE tickets SET last_synced_at = now() - interval '1 day' WHERE id = $1`, [t!.id])
    await ticketsPass(db.pool)
    expect((await ticketOf(fid))!.state).toBe('closed')
    await expect(setProjectTicketSettings(db.pool, projectId, { tracker_id: jira.id, project_key: 'sec;x', min_severity: 'high' }, actor)).rejects.toThrow()
    // Gestionnaire qui suit des tickets : jamais supprimé (ses résultats auraient un second ticket ailleurs).
    await setProjectTicketSettings(db.pool, projectId, { tracker_id: null, project_key: null, min_severity: 'high' }, actor)
    await expect(deleteTracker(db.pool, jira.id, actor)).rejects.toMatchObject({ code: 'E_PRECONDITION' })
  })

  it('W13 : alerte de veille → ticket sans attendre le tri ; reprise sans alerte et seuil respectés', async () => {
    const alerted = await finding({ severity: 'critical', tool: 'osv-scanner' })
    const baseline = await finding({ severity: 'critical', tool: 'osv-scanner' })
    const low = await finding({ severity: 'medium', tool: 'osv-scanner' })
    const old = await finding({ severity: 'critical', tool: 'osv-scanner' })
    const alert = (fid: string, base: boolean, at = 'now()') => db.pool.query(
      `INSERT INTO veille_alerts (finding_id, project_id, advisory, reasons, baseline, alerted_at, updated_at)
       VALUES ($1, $2, 'CVE-2026-1001', '{exploited}', $3, ${at}, now())`, [fid, projectId, base])
    await alert(alerted, false)
    await alert(baseline, true)
    await alert(low, false)
    await alert(old, false, `now() - interval '31 days'`)
    await ticketsPass(db.pool)
    expect(await ticketOf(alerted)).toMatchObject({ linked_by: 'created' })
    expect(await ticketOf(baseline)).toBeUndefined()
    expect(await ticketOf(low)).toBeUndefined()
    expect(await ticketOf(old)).toBeUndefined()
    // Sans alerte (reprise) ou résultat trié faux positif : rien, même demandé par la veille.
    expect(await ensureTicket(db.pool, baseline, { veille: true })).toEqual({ status: 'skipped', reason: 'not-confirmed' })
    await db.pool.query(`UPDATE findings SET status = 'false-positive', status_by = $2, status_at = now() WHERE id = $1`, [low, human])
    expect(await ensureTicket(db.pool, low, { veille: true })).toEqual({ status: 'skipped', reason: 'not-confirmed' })
  })
})
