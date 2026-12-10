// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Sauvegardes globales (1.0, chantier C, contrat 57) contre un vrai
// PostgreSQL 16, par la console complète : une personne admin seulement (ni
// opérateur, ni lecteur, ni compte agent) ; la clé n'est rendue qu'une fois,
// à sa création, et n'est utilisée qu'après confirmation ; ni la clé ni les
// secrets SMB et S3 n'apparaissent dans l'API, les demandes au helper, le
// journal d'audit ou la sortie de la console ; demandes déposées avec des
// identifiants seulement ; santé et notification d'échec.

import { execFileSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { readdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { backupHealth, backupKeyFingerprint } from '../../server/backup/backups'
import { errorCode, notifyBackupFailures } from '../../server/backup/notify'

const CRYPT = join(__dirname, '..', '..', '..', 'src', 'rootfs', 'usr', 'lib', 'scanoria', 'backup', 'crypt.mjs')

describe.skipIf(!DATABASE_URL)('sauvegardes globales (PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let operator: Client
  let viewer: Client
  let agent: Client
  let keyValue = ''
  let localId = ''
  // Secrets fabriqués à l'exécution : jamais de littéral d'apparence réelle dans le dépôt.
  const smbPassword = `smb-${randomBytes(12).toString('hex')}`
  const s3Secret = randomBytes(24).toString('base64url')
  const s3Rotated = randomBytes(24).toString('base64url')
  const logs: string[] = []

  const requestsOf = async (type?: string) => {
    const dir = join(h.root, 'requests', 'incoming')
    const out: Record<string, unknown>[] = []
    for (const f of (await readdir(dir)).sort((a, b) => a.localeCompare(b))) {
      const r = JSON.parse(await readFile(join(dir, f), 'utf8')) as Record<string, unknown>
      if (!type || r.type === type) out.push(r)
    }
    return out
  }
  const secrets = () => [keyValue, smbPassword, s3Secret, s3Rotated].filter(Boolean)
  /** Tout ce que la console a pu montrer ou écrire hors de la table credentials. */
  const everywhere = async () => {
    const audit = await h.db.pool.query('SELECT details::text FROM audit_log')
    const reqs = await h.db.pool.query('SELECT params::text FROM helper_requests')
    const settings = await h.db.pool.query('SELECT value::text FROM appliance_settings')
    const dests = await h.db.pool.query('SELECT config::text FROM backup_destinations')
    return [JSON.stringify(await requestsOf()), ...audit.rows.map(r => r.details), ...reqs.rows.map(r => r.params),
      ...settings.rows.map(r => r.value), ...dests.rows.map(r => r.config), logs.join('\n')].join('\n')
  }

  beforeAll(async () => {
    for (const m of ['log', 'info', 'warn', 'error', 'debug'] as const) {
      const orig = console[m].bind(console)
      vi.spyOn(console, m).mockImplementation((...args: unknown[]) => {
        logs.push(args.map(a => (typeof a === 'string' ? a : JSON.stringify(a))).join(' '))
        orig(...args)
      })
    }
    h = await startHarness('backup-api')
    admin = await h.login('badmin', 'admin')
    operator = await h.login('boperator', 'operator')
    viewer = await h.login('bviewer', 'viewer')
    agent = await h.login('bagent', 'admin')
    await h.db.pool.query(`UPDATE users SET kind = 'agent' WHERE username = 'bagent'`)
  })
  afterAll(async () => {
    vi.restoreAllMocks()
    await h?.close()
  })

  it('droits : administrateur humain seulement, sur toutes les routes', async () => {
    const id = randomUUID()
    const routes: [string, string, unknown][] = [
      ['GET', '/api/backups', undefined],
      ['PUT', '/api/backups/settings', { external: true }],
      ['POST', '/api/backups/key', { mode: 'generate' }],
      ['POST', '/api/backups/key/confirm', { value: 'a'.repeat(43) }],
      ['POST', '/api/backups/destinations', { name: 'x', kind: 'local' }],
      ['PUT', `/api/backups/destinations/${id}`, {}],
      ['DELETE', `/api/backups/destinations/${id}`, undefined],
      ['POST', `/api/backups/destinations/${id}/test`, undefined],
      ['POST', '/api/backups/runs', {}],
      ['POST', `/api/backups/runs/${id}/verify`, undefined],
      ['POST', `/api/backups/runs/${id}/restore`, { confirm: true }],
    ]
    for (const [method, path, json] of routes) {
      expect((await h.call(path, { method, json })).status, `${method} ${path}`).toBe(401)
      expect((await h.call(path, { method, json, client: viewer })).status, `${method} ${path}`).toBe(403)
      expect((await h.call(path, { method, json, client: operator })).status, `${method} ${path}`).toBe(403)
      const a = await h.call(path, { method, json, client: agent })
      expect(a.status, `${method} ${path}`).toBe(403)
      expect(a.data).toMatchObject({ data: { reason: 'not-human' } })
    }
    expect(await requestsOf()).toEqual([])
  })

  it('aperçu vide : aucune destination, aucune clé, santé « none »', async () => {
    const r = await h.call('/api/backups', { client: admin })
    expect(r.status).toBe(200)
    expect(r.data).toMatchObject({
      key: { state: 'none', fingerprint: null }, settings: { external: false }, destinations: [], runs: [], health: { state: 'none' },
      schedule: { time: '01:15', restore_test_days: 30 },
    })
  })

  it('sauvegardée en externe (VM) : santé « external », tracé dans l’audit, réversible', async () => {
    expect((await h.call('/api/backups/settings', { method: 'PUT', client: admin, json: { external: 'oui' } })).status).toBe(400)
    expect((await h.call('/api/backups/settings', { method: 'PUT', client: admin, json: { external: true, x: 1 } })).status).toBe(400)
    const r = await h.call('/api/backups/settings', { method: 'PUT', client: admin, json: { external: true } })
    expect(r.status).toBe(200)
    expect(r.data).toEqual({ settings: { external: true } })
    const on = await h.call('/api/backups', { client: admin })
    expect(on.data).toMatchObject({ settings: { external: true }, health: { state: 'external' } })
    const audit = await h.db.pool.query(`SELECT details FROM audit_log WHERE action = 'backup.settings' ORDER BY id DESC LIMIT 1`)
    expect(audit.rows[0]?.details).toMatchObject({ external: true })
    expect((await h.call('/api/backups/settings', { method: 'PUT', client: admin, json: { external: false } })).status).toBe(200)
    expect((await h.call('/api/backups', { client: admin })).data).toMatchObject({ settings: { external: false }, health: { state: 'none' } })
  })

  it('première destination : la clé est créée et rendue une seule fois, l’essai est demandé', async () => {
    expect((await h.call('/api/backups/destinations', { method: 'POST', client: admin, json: { name: 'Local', kind: 'local' } })).status).toBe(400)
    expect((await h.call('/api/backups/destinations', { method: 'POST', client: admin, json: { name: 'local', kind: 'tape' } })).status).toBe(400)
    const r = await h.call('/api/backups/destinations', { method: 'POST', client: admin, json: { name: 'local', kind: 'local' } })
    expect(r.status).toBe(202)
    expect(r.data.destination).toMatchObject({ name: 'local', kind: 'local', retention_count: 7, retention_days: 30, enabled: true, credential: null })
    expect(r.data.key.value).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(r.data.key.fingerprint).toBe(backupKeyFingerprint(r.data.key.value))
    keyValue = r.data.key.value
    localId = r.data.destination.id
    const tests = await requestsOf('test-backup-destination')
    expect(tests.map(q => q.params)).toEqual([{ destination_id: localId }])

    const again = await h.call('/api/backups', { client: admin })
    expect(again.data.key).toMatchObject({ state: 'pending', fingerprint: r.data.key.fingerprint })
    expect(again.data.health.state).toBe('key')
    expect(again.text).not.toContain(keyValue)
    // Une destination de même nom est refusée.
    expect((await h.call('/api/backups/destinations', { method: 'POST', client: admin, json: { name: 'local', kind: 'local' } })).status).toBe(409)
  })

  it('la clé confirmée par le helper est la même que celle de la console (crypt.mjs fingerprint)', async () => {
    const pending = (await h.db.pool.query<{ value: { credential_id: string } }>(
      `SELECT value FROM appliance_settings WHERE key = 'backup.pending_key_credential_id'`)).rows[0]!.value
    const sealed = (await h.db.pool.query<{ b64: string }>(
      `SELECT translate(encode(secret_enc, 'base64'), E'\\n', '') AS b64 FROM credentials WHERE id = $1 AND kind = 'backup-key'`, [pending.credential_id])).rows[0]!.b64
    const file = join(h.root, 'sealed.b64')
    await writeFile(file, sealed, { mode: 0o600 })
    const out = execFileSync(process.execPath, [CRYPT, 'fingerprint', join(h.root, 'secret.key'), pending.credential_id, file], { encoding: 'utf8' })
    expect(out.trim()).toBe(backupKeyFingerprint(keyValue))
  })

  it('aucune sauvegarde tant que la clé n’est pas confirmée ; confirmation par la clé entière', async () => {
    const blocked = await h.call('/api/backups/runs', { method: 'POST', client: admin, json: {} })
    expect(blocked.status).toBe(409)
    expect(blocked.data).toMatchObject({ data: { reason: 'key' } })
    expect((await h.call('/api/backups/key/confirm', { method: 'POST', client: admin, json: { value: 'abc' } })).status).toBe(400)
    // Copie altérée au milieu, fin juste : refusée (la clé entière est comparée).
    const mid = keyValue[20] === 'A' ? 'B' : 'A'
    const altered = keyValue.slice(0, 20) + mid + keyValue.slice(21)
    const wrong = await h.call('/api/backups/key/confirm', { method: 'POST', client: admin, json: { value: altered } })
    expect(wrong.status).toBe(400)
    expect(wrong.data).toMatchObject({ data: { reason: 'key-mismatch' } })
    const ok = await h.call('/api/backups/key/confirm', { method: 'POST', client: admin, json: { value: keyValue } })
    expect(ok.status).toBe(200)
    expect(ok.data.key).toMatchObject({ state: 'confirmed', fingerprint: backupKeyFingerprint(keyValue) })
    expect(ok.text).not.toContain(keyValue)
    // L'indice en clair de la clé ne porte que son empreinte publique.
    const hints = await h.db.pool.query<{ hint: string }>(`SELECT hint FROM credentials WHERE kind = 'backup-key'`)
    expect(hints.rows.map(r => r.hint)).toEqual([`#${backupKeyFingerprint(keyValue).slice(0, 16)}`])
    // Le réglage lu par le helper désigne la clé (chaîne JSON) ; plus de clé en attente.
    const s = await h.db.pool.query<{ key: string, value: unknown }>(`SELECT key, value FROM appliance_settings WHERE key LIKE 'backup.%' ORDER BY key`)
    const byKey = Object.fromEntries(s.rows.map(r => [r.key, r.value]))
    expect(typeof byKey['backup.key_credential_id']).toBe('string')
    expect(byKey['backup.pending_key_credential_id']).toBeUndefined()
    // Ni nouvelle clé, ni reprise, une fois une clé confirmée ; une nouvelle destination ne rend plus de clé.
    expect((await h.call('/api/backups/key', { method: 'POST', client: admin, json: { mode: 'generate' } })).data).toMatchObject({ data: { reason: 'key-confirmed' } })
    expect((await h.call('/api/backups/key', { method: 'POST', client: admin, json: { mode: 'import', value: 'A'.repeat(43) } })).status).toBe(409)
    const second = await h.call('/api/backups/destinations', { method: 'POST', client: admin, json: { name: 'local-2', kind: 'local', enabled: false } })
    expect(second.status).toBe(202)
    expect(second.data.key).toBeUndefined()
  })

  it('destinations SMB, NFS et S3 : configuration validée, secrets chiffrés et jamais rendus', async () => {
    const post = (json: unknown) => h.call('/api/backups/destinations', { method: 'POST', client: admin, json })
    expect((await post({ name: 'smb', kind: 'smb', config: { host: 'nas.exemple.test', share: 'scanoria' } })).data).toMatchObject({ data: { reason: 'credential-required' } })
    expect((await post({ name: 'smb', kind: 'smb', config: { host: 'nas.exemple.test', share: 'a/b' }, credential: { username: 'svc', secret: smbPassword } })).data).toMatchObject({ data: { reason: 'config-share' } })
    expect((await post({ name: 'smb', kind: 'smb', config: { host: 'nas.exemple.test', share: 'x', path: '../etc' }, credential: { username: 'svc', secret: smbPassword } })).status).toBe(400)
    expect((await post({ name: 'nfs', kind: 'nfs', config: { host: '192.0.2.30', export: '/srv' }, credential: { username: 'x', secret: smbPassword } })).data).toMatchObject({ data: { reason: 'credential-unexpected' } })
    expect((await post({ name: 's3', kind: 's3', config: { endpoint: 'ftp://s3.exemple.test', bucket: 'scanoria' }, credential: { username: 'AKEXEMPLE', secret: s3Secret } })).data).toMatchObject({ data: { reason: 'config-endpoint' } })
    expect((await post({ name: 's3', kind: 's3', config: { endpoint: 'https://u@s3.exemple.test', bucket: 'scanoria' }, credential: { username: 'AKEXEMPLE', secret: s3Secret } })).status).toBe(400)
    expect((await post({ name: 's3', kind: 's3', config: { endpoint: 'https://s3.exemple.test', bucket: 'scanoria', extra: 'x' }, credential: { username: 'AKEXEMPLE', secret: s3Secret } })).status).toBe(400)

    const smb = await post({ name: 'smb', kind: 'smb', config: { host: 'nas.exemple.test', share: 'scanoria', path: 'appliance', version: '3.0', domain: '' }, credential: { username: 'svc-backup', secret: smbPassword } })
    expect(smb.status).toBe(202)
    expect(smb.data.destination).toMatchObject({ kind: 'smb', config: { host: 'nas.exemple.test', share: 'scanoria', path: 'appliance', version: '3.0' }, credential: { username: 'svc-backup' } })
    expect(smb.data.destination.config.domain).toBeUndefined()
    expect(smb.text).not.toContain(smbPassword)
    const nfs = await post({ name: 'nfs', kind: 'nfs', config: { host: '192.0.2.30:2049', export: '/srv/backup' } })
    expect(nfs.status).toBe(202)
    const s3 = await post({ name: 's3', kind: 's3', config: { endpoint: 'https://s3.exemple.test:9000', bucket: 'scanoria', prefix: 'appliance/' }, credential: { username: 'AKEXEMPLE', secret: s3Secret }, retention_count: 14, retention_days: 90 })
    expect(s3.status).toBe(202)
    expect(s3.text).not.toContain(s3Secret)

    // Chiffrés en base (kind et utilisateur lisibles, valeur jamais en clair).
    const creds = await h.db.pool.query<{ kind: string, username: string, secret_enc: Buffer }>(
      `SELECT kind, username, secret_enc FROM credentials WHERE kind IN ('smb-password', 's3-secret', 'backup-key') ORDER BY kind`)
    expect(creds.rows.map(r => r.kind)).toEqual(['backup-key', 's3-secret', 'smb-password'])
    for (const r of creds.rows) {
      for (const s of secrets()) expect(r.secret_enc.toString('latin1')).not.toContain(s)
    }

    // Modification : le type ne change pas ; secret remplacé (rotation) ; un essai est redemandé.
    const s3Id = s3.data.destination.id as string
    expect((await h.call(`/api/backups/destinations/${s3Id}`, { method: 'PUT', client: admin, json: { kind: 'local' } })).status).toBe(400)
    const before = (await requestsOf('test-backup-destination')).length
    const put = await h.call(`/api/backups/destinations/${s3Id}`, { method: 'PUT', client: admin, json: { credential: { username: 'AKEXEMPLE2', secret: s3Rotated } } })
    expect(put.status).toBe(200)
    expect(put.data.request_id).toEqual(expect.any(String))
    expect(put.data.destination.credential).toMatchObject({ username: 'AKEXEMPLE2' })
    expect((await requestsOf('test-backup-destination')).length).toBe(before + 1)
    const ret = await h.call(`/api/backups/destinations/${s3Id}`, { method: 'PUT', client: admin, json: { retention_count: 3 } })
    expect(ret.data).toMatchObject({ destination: { retention_count: 3 }, request_id: null })

    const all = await h.call('/api/backups', { client: admin })
    for (const s of secrets()) expect(all.text).not.toContain(s)
    for (const s of secrets()) expect(await everywhere()).not.toContain(s)
  })

  it('sauvegarde à la demande : destination non essayée refusée, demande run-backup par identifiant', async () => {
    const dests = (await h.call('/api/backups', { client: admin })).data.destinations as { id: string, name: string }[]
    const smbId = dests.find(d => d.name === 'smb')!.id
    const untested = await h.call('/api/backups/runs', { method: 'POST', client: admin, json: { destination_id: smbId } })
    expect(untested.status).toBe(409)
    expect(untested.data).toMatchObject({ data: { reason: 'untested' } })
    // Le disque local n'a pas d'adresse à essayer.
    const r = await h.call('/api/backups/runs', { method: 'POST', client: admin, json: { destination_id: localId } })
    expect(r.status).toBe(202)
    const runId = r.data.runs[0].run_id as string
    expect((await requestsOf('run-backup')).map(q => q.params)).toEqual([{ run_id: runId }])
    const row = (await h.db.pool.query(`SELECT status, trigger, created_by IS NOT NULL AS by FROM backup_runs WHERE id = $1`, [runId])).rows[0]
    expect(row).toEqual({ status: 'pending', trigger: 'manual', by: true })
    const busy = await h.call('/api/backups/runs', { method: 'POST', client: admin, json: { destination_id: localId } })
    expect(busy.data).toMatchObject({ data: { reason: 'busy' } })
    // Nouvel essai : refusé tant que le précédent n'est pas terminé, puis accepté.
    expect((await h.call(`/api/backups/destinations/${localId}/test`, { method: 'POST', client: admin })).data).toMatchObject({ data: { reason: 'busy' } })
    await h.db.pool.query(`UPDATE helper_requests SET status = 'ok', code = 'OK', finished_at = now() WHERE type = 'test-backup-destination' AND params->>'destination_id' = $1`, [localId])
    const t = await h.call(`/api/backups/destinations/${localId}/test`, { method: 'POST', client: admin })
    expect(t.status).toBe(202)
    expect(t.data.destination.request).toMatchObject({ status: 'pending' })
    expect((await h.call(`/api/backups/destinations/${randomUUID()}/test`, { method: 'POST', client: admin })).status).toBe(404)
    // Toutes les destinations : la sauvegarde SMB n'a pas été essayée.
    expect((await h.call('/api/backups/runs', { method: 'POST', client: admin, json: {} })).status).toBe(409)
  })

  it('vérification et restauration : réussie seulement, restauration confirmée, aucune action concurrente', async () => {
    const run = (await h.db.pool.query<{ id: string }>(`SELECT id::text FROM backup_runs WHERE destination_id = $1`, [localId])).rows[0]!.id
    expect((await h.call(`/api/backups/runs/${run}/verify`, { method: 'POST', client: admin })).data).toMatchObject({ data: { reason: 'not-succeeded' } })
    // Le helper termine la sauvegarde.
    await h.db.pool.query(
      `UPDATE backup_runs SET status = 'succeeded', started_at = now(), finished_at = now(), size_bytes = 4096, sha256 = $2,
              contents = $3::jsonb WHERE id = $1`,
      [run, 'a'.repeat(64), JSON.stringify({ appliance_version: '1.0.0', schema_version: 25, key_fingerprint: backupKeyFingerprint(keyValue),
        modules: [{ id: 'sonarqube', version: '26.1.0', volumes: ['data'] }], files: 4, plain_bytes: 9000, unknown: 'x' })])
    const list = await h.call('/api/backups', { client: admin })
    const shown = (list.data.runs as { id: string, contents: Record<string, unknown> }[]).find(r => r.id === run)!
    expect(shown.contents).toEqual({ appliance_version: '1.0.0', schema_version: 25, key_fingerprint: backupKeyFingerprint(keyValue),
      files: 4, plain_bytes: 9000, modules: [{ id: 'sonarqube', version: '26.1.0' }] })

    expect((await h.call(`/api/backups/runs/${randomUUID()}/verify`, { method: 'POST', client: admin })).status).toBe(404)
    expect((await h.call('/api/backups/runs/x/verify', { method: 'POST', client: admin })).status).toBe(404)
    const v = await h.call(`/api/backups/runs/${run}/verify`, { method: 'POST', client: admin })
    expect(v.status).toBe(202)
    expect((await h.call(`/api/backups/runs/${run}/restore`, { method: 'POST', client: admin, json: { confirm: true } })).data).toMatchObject({ data: { reason: 'busy' } })
    await h.db.pool.query(`UPDATE helper_requests SET status = 'ok', code = 'OK', finished_at = now() WHERE id = $1`, [v.data.request_id])
    expect((await h.call(`/api/backups/runs/${run}/restore`, { method: 'POST', client: admin, json: {} })).status).toBe(400)
    expect((await h.call(`/api/backups/runs/${run}/restore`, { method: 'POST', client: admin, json: { confirm: false } })).status).toBe(400)
    const rr = await h.call(`/api/backups/runs/${run}/restore`, { method: 'POST', client: admin, json: { confirm: true } })
    expect(rr.status).toBe(202)
    expect(rr.data.run.request).toMatchObject({ mode: 'restore', status: 'pending' })
    // Fichiers horodatés à la seconde : ordre indifférent.
    expect((await requestsOf('restore-backup')).map(q => q.params)).toEqual(expect.arrayContaining([
      { run_id: run, mode: 'verify' }, { run_id: run, mode: 'restore', confirm: true },
    ]))
    expect((await requestsOf('restore-backup')).length).toBe(2)
    const audit = await h.db.pool.query(`SELECT action FROM audit_log WHERE target_id = $1 ORDER BY id`, [run])
    expect(audit.rows.map(r => r.action)).toEqual(['backup.run.start', 'backup.run.verify', 'backup.run.restore'])
  })

  it('santé : vieille sauvegarde, jamais restaurée à l’essai, à jour, puis en échec', async () => {
    const pool = h.db.pool
    await pool.query(`UPDATE backup_destinations SET enabled = false WHERE id <> $1`, [localId])
    await pool.query(`UPDATE backup_runs SET finished_at = now() - interval '3 days', restore_tested_at = NULL`)
    expect((await backupHealth(pool)).state).toBe('stale')
    await pool.query(`UPDATE backup_runs SET finished_at = now() - interval '1 hour'`)
    expect((await backupHealth(pool)).state).toBe('untested')
    await pool.query(`UPDATE backup_runs SET restore_tested_at = now() - interval '40 days'`)
    expect((await backupHealth(pool)).state).toBe('untested')
    await pool.query(`UPDATE backup_runs SET restore_tested_at = now()`)
    const ok = await backupHealth(pool)
    expect(ok).toMatchObject({ state: 'ok', failed: [] })
    expect(ok.last_success_at).toEqual(expect.any(String))
    await pool.query(`INSERT INTO backup_runs (destination_id, trigger, status, finished_at, error) VALUES ($1, 'schedule', 'failed', now(), $2)`,
      [localId, 'E_BACKUP_MOUNT: mount //nas.exemple.test/scanoria failed'])
    expect(await backupHealth(pool)).toMatchObject({ state: 'failed', failed: ['local'] })
    // La notification ne porte que le code (jamais le message du helper) et ne lève jamais.
    expect(errorCode('E_BACKUP_MOUNT: mount //nas.exemple.test/x failed')).toBe('E_BACKUP_MOUNT')
    expect(errorCode('texte libre')).toBeNull()
    expect(errorCode(null)).toBeNull()
    await expect(notifyBackupFailures(pool)).resolves.toEqual(expect.any(Number))
  })

  it('suppression : historique et secret retirés, le helper retire l’épinglage', async () => {
    const dests = (await h.call('/api/backups', { client: admin })).data.destinations as { id: string, name: string }[]
    const smb = dests.find(d => d.name === 'smb')!
    const credId = (await h.db.pool.query<{ c: string }>(`SELECT credential_id::text AS c FROM backup_destinations WHERE id = $1`, [smb.id])).rows[0]!.c
    // Essai encore en cours chez le helper : pas de suppression ; puis l'essai se termine.
    expect((await h.call(`/api/backups/destinations/${smb.id}`, { method: 'DELETE', client: admin })).data).toMatchObject({ data: { reason: 'busy' } })
    await h.db.pool.query(`UPDATE helper_requests SET status = 'error', code = 'E_BACKUP_UNRESOLVED', finished_at = now() WHERE type = 'test-backup-destination'`)
    const del = await h.call(`/api/backups/destinations/${smb.id}`, { method: 'DELETE', client: admin })
    expect(del.status).toBe(202)
    expect((await h.db.pool.query(`SELECT 1 FROM credentials WHERE id = $1`, [credId])).rowCount).toBe(0)
    expect((await h.db.pool.query(`SELECT 1 FROM backup_destinations WHERE id = $1`, [smb.id])).rowCount).toBe(0)
    expect((await requestsOf('test-backup-destination')).filter(q => (q.params as { destination_id: string }).destination_id === smb.id).length).toBe(2)
    expect((await h.call(`/api/backups/destinations/${smb.id}`, { method: 'DELETE', client: admin })).status).toBe(404)
    // Une destination dont une sauvegarde est en cours ne se supprime pas.
    await h.db.pool.query(`INSERT INTO backup_runs (destination_id, trigger, status) VALUES ($1, 'manual', 'running')`, [localId])
    expect((await h.call(`/api/backups/destinations/${localId}`, { method: 'DELETE', client: admin })).data).toMatchObject({ data: { reason: 'busy' } })
  })

  it('reprise d’une clé existante sur une installation neuve : confirmée d’emblée, même empreinte', async () => {
    await h.db.pool.query(`DELETE FROM appliance_settings WHERE key LIKE 'backup.%'`)
    expect((await h.call('/api/backups', { client: admin })).data.key.state).toBe('none')
    expect((await h.call('/api/backups/key', { method: 'POST', client: admin, json: { mode: 'import', value: 'court' } })).status).toBe(400)
    expect((await h.call('/api/backups/key', { method: 'POST', client: admin, json: { mode: 'import', value: `${'#'.repeat(43)}` } })).data).toMatchObject({ data: { reason: 'key' } })
    const r = await h.call('/api/backups/key', { method: 'POST', client: admin, json: { mode: 'import', value: ` ${keyValue} ` } })
    expect(r.status).toBe(200)
    expect(r.data.key).toMatchObject({ state: 'confirmed', fingerprint: backupKeyFingerprint(keyValue) })
    expect(r.text).not.toContain(keyValue)
    for (const s of secrets()) expect(await everywhere()).not.toContain(s)
  })

  it('une clé en attente se remplace : la nouvelle seule est utilisable', async () => {
    await h.db.pool.query(`DELETE FROM appliance_settings WHERE key LIKE 'backup.%'`)
    const count = async () => (await h.db.pool.query<{ n: number }>(`SELECT count(*)::int AS n FROM credentials WHERE kind = 'backup-key'`)).rows[0]!.n
    const a = await h.call('/api/backups/key', { method: 'POST', client: admin, json: { mode: 'generate' } })
    const afterA = await count()
    const b = await h.call('/api/backups/key', { method: 'POST', client: admin, json: { mode: 'generate' } })
    expect(a.status).toBe(200)
    expect(a.data.value).not.toBe(b.data.value)
    // La première clé en attente est effacée de la base.
    expect(await count()).toBe(afterA)
    expect((await h.call('/api/backups/key/confirm', { method: 'POST', client: admin, json: { value: String(a.data.value) } })).status).toBe(400)
    expect((await h.call('/api/backups/key/confirm', { method: 'POST', client: admin, json: { value: String(b.data.value) } })).status).toBe(200)
  })
})
