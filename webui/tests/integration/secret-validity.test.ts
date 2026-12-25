// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.3 (Q6) : conclusions du module secret-check rattachées aux secrets, filtre
// de la liste, et rien d'autre de changé (gravité, statut, suivi).

import { readFileSync } from 'node:fs'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { USABLE_KINDS, UNUSABLE_KINDS, validityKind, type SecretValidity } from '../../shared/secret-validity'
import { parseSecretCheck, recordSecretValidity, validityFor, type SecretFact } from '../../server/findings/secret-validity'
import { parseSarif } from '../../server/findings/parse'
import { getFinding, listFindings } from '../../server/findings/triage'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'

const recorded = () => JSON.parse(readFileSync(new URL('../../../modules/secret-check/tests/recorded.sarif', import.meta.url), 'utf8')) as { runs: { results: Record<string, unknown>[] }[] }
/** Fait d'une clé liée à un certificat : aucune clé, même d'essai, n'entre dans le dépôt (b70 en tire à l'exécution). */
const CERTIFICATE = { ruleId: 'secret-check/private-key', kind: 'informational', level: 'none', message: { text: 'certificate' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'tls/serveur.key' }, region: { startLine: 1 } } }], properties: { state: 'certificate', expires_at: '2026-12-26T10:34:35Z' } }

describe('validité hors ligne : lecture', () => {
  it('sortie réelle du module : faits lus, jamais des résultats d’analyse', () => {
    const facts = parseSecretCheck(recorded())!
    expect(facts).toHaveLength(6)
    expect(facts[0]).toEqual({ kind: 'jwt', path: '.env', line: 2, state: 'expires', expires_at: '2020-01-01T00:00:00Z' })
    expect(parseSarif(recorded(), { moduleId: 'secret-check', moduleCategories: ['secrets'] })).toEqual({ findings: [], issues: [] })
  })

  it('document hostile : entrées douteuses écartées', () => {
    expect(parseSecretCheck(null)).toBeNull()
    expect(parseSecretCheck({ runs: [{ tool: { driver: { name: 'gitleaks' } } }] })).toBeNull()
    const doc = recorded()
    const base = doc.runs[0]!.results[0]!
    const at = (uri: unknown, startLine: unknown = 1) => [{ physicalLocation: { artifactLocation: { uri }, region: { startLine } } }]
    doc.runs[0]!.results = [null, 3, { ...base, ruleId: 'autre/jwt' }, { ...base, locations: at('../../etc/passwd') }, { ...base, locations: at('a', 0) },
      { ...base, properties: { state: 'sûr' } }, { ...base, properties: { state: 'expires' } }, { ...base, properties: { state: 'expires', expires_at: '2020-13-45T00:00:00Z' } },
      { ...base, properties: { state: 'expires', expires_at: '2026-02-31T00:00:00Z' } }, { ...base, properties: { state: 'certificate' } },
      { ...base, properties: { state: 'example', expires_at: '2020-01-01T00:00:00Z' } }] as Record<string, unknown>[]
    expect(parseSecretCheck(doc)).toEqual([])
  })

  it('date comparée au jour de lecture ; sans conclusion, inconnu', () => {
    const v: SecretValidity = { state: 'expires', expires_at: '2026-12-25T00:00:00Z' }
    expect(validityKind(v, new Date('2026-12-24T23:59:59Z'))).toBe('expires')
    expect(validityKind(v, new Date('2026-12-25T00:00:00Z'))).toBe('expired')
    expect(validityKind({ ...v, state: 'certificate' }, new Date('2026-12-24T00:00:00Z'))).toBe('cert-expires')
    expect(validityKind({ ...v, state: 'certificate' }, new Date('2026-12-26T00:00:00Z'))).toBe('cert-expired')
    for (const g of [USABLE_KINDS, UNUSABLE_KINDS]) expect(g).not.toContain('cert-expired')
    expect(validityKind({ state: 'expires', expires_at: null })).toBe('unknown')
    expect(validityKind(null)).toBe('unknown')
    for (const g of [USABLE_KINDS, UNUSABLE_KINDS]) expect(g).not.toContain('unknown')
  })

  it('rattachement par fichier, lignes et type ; faits contradictoires : rien', () => {
    const f = (kind: string, line: number, state: SecretFact['state'], expires_at: string | null = null): SecretFact => ({ kind, path: 'a.env', line, state, expires_at })
    const row = { id: 'x', path: 'a.env', start_line: 3, end_line: 5, rule_id: 'generic-api-key', secret_type: 'generic-api-key' }
    expect(validityFor(row, [f('jwt', 4, 'no-expiry')])).toEqual({ state: 'no-expiry', expires_at: null })
    expect(validityFor(row, [f('jwt', 2, 'no-expiry'), f('jwt', 6, 'no-expiry')])).toBeNull()
    expect(validityFor(row, [f('jwt', 4, 'no-expiry'), f('github', 4, 'checksum-bad')])).toBeNull()
    expect(validityFor({ ...row, rule_id: 'github-pat' }, [f('jwt', 4, 'no-expiry'), f('github', 4, 'checksum-bad')])).toEqual({ state: 'checksum-bad', expires_at: null })
    expect(validityFor({ ...row, rule_id: 'private-key' }, [f('jwt', 4, 'no-expiry')])).toBeNull()
    // Type inconnu : le voisin de ligne n'écarte jamais un secret.
    for (const s of ['example', 'test', 'public', 'checksum-bad'] as const) expect(validityFor(row, [f('known', 4, s)])).toBeNull()
    expect(validityFor(row, [f('jwt', 4, 'expires', '2020-01-01T00:00:00Z')])).toBeNull()
    expect(validityFor({ ...row, rule_id: 'azure-storage-account-key' }, [f('known', 4, 'example')])).toEqual({ state: 'example', expires_at: null })
    expect(validityFor({ ...row, rule_id: 'github-fine-grained-pat' }, [f('github', 4, 'checksum-bad')])).toBeNull()
    expect(validityFor({ ...row, path: null }, [f('jwt', 4, 'no-expiry')])).toBeNull()
  })
})

describe.skipIf(!DATABASE_URL)('validité hors ligne : base (PostgreSQL)', () => {
  let db: TestDatabase
  let scansDir: string
  let projectId: string
  const ids: Record<string, string> = {}

  beforeAll(async () => {
    db = await createTestDatabase()
    scansDir = await mkdtemp(join(tmpdir(), 'scanoria-validity-'))
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('app', 'Application', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`)).rows[0]!.id
  })
  afterAll(async () => {
    await db?.drop()
    if (scansDir) await rm(scansDir, { recursive: true, force: true })
  })

  async function scan(number: number, module: 'ok' | 'error' | null, body = JSON.stringify(recorded())) {
    const { id, job_id: job } = (await db.pool.query<{ id: string, job_id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at)
       VALUES ($1, $2, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', gen_random_uuid(), now())
       RETURNING id, job_id`, [projectId, number])).rows[0]!
    const dir = join(scansDir, 'results', job)
    await mkdir(join(dir, 'secret-check'), { recursive: true })
    await writeFile(join(dir, 'secret-check', 'secrets.sarif'), body)
    const times = { started_at: '2026-12-25T10:00:00Z', finished_at: '2026-12-25T10:01:00Z' }
    await writeFile(join(dir, 'result.json'), JSON.stringify({
      schema: 1, id: job, scan_id: id, status: 'ok', error: null, ...times,
      source: { kind: 'archive', commit: null, history: 'none', files: 7, bytes: 100, skipped: [] },
      modules: module
        ? [{ id: 'secret-check', version: '1.0.0', status: module, error: null, image_digest: `sha256:${'a'.repeat(64)}`, feeds: [], ...times, exit_code: 0, outputs: { sarif: 'secret-check/secrets.sarif' }, log: null }]
        : [],
    }))
    return id
  }
  async function secret(scanId: string, name: string, path: string, line: number, extra: Record<string, unknown> = {}) {
    const row: Record<string, unknown> = { tool: 'gitleaks', rule_id: 'generic-api-key', category: 'secrets', severity: 'high', title: name, path, start_line: line, end_line: line, secret_type: 'generic-api-key', secret_state: 'to-revoke', ...extra }
    const cols = Object.keys(row)
    ids[name] = (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, last_scan_id, ${cols.join(', ')})
       VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), $2, ${cols.map((_, i) => `$${i + 3}`).join(', ')}) RETURNING id`, [projectId, scanId, ...cols.map(c => row[c])])).rows[0]!.id
    await db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scanId, ids[name]])
  }
  const validity = async (name: string) => (await getFinding(db.pool, ids[name]!))!.secret_validity
  const link = (scanId: string) => db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) SELECT $1, id, false FROM findings', [scanId])

  it('état posé sur les secrets du code, filtre à trois groupes, gravité et suivi inchangés', async () => {
    const doc = recorded()
    doc.runs[0]!.results.push(CERTIFICATE)
    const id = await scan(1, 'ok', JSON.stringify(doc))
    await secret(id, 'expire', '.env', 2, { rule_id: 'jwt', secret_type: 'jwt' })
    await secret(id, 'futur', '.env', 3, { rule_id: 'jwt', secret_type: 'jwt' })
    await secret(id, 'serveur', 'tls/serveur.key', 1, { rule_id: 'private-key', secret_type: 'private-key' })
    await secret(id, 'faux', '.env', 6, { rule_id: 'github-pat', secret_type: 'github-pat' })
    await secret(id, 'cle', 'tls/seule.key', 1, { rule_id: 'private-key', secret_type: 'private-key' })
    await secret(id, 'ancien', '.env', 2, { historical: true })
    await secret(id, 'code', '.env', 2, { category: 'sast', secret_type: null, secret_state: null })
    expect(await recordSecretValidity(db.pool, { scanId: id, projectId, scansDir })).toBe(4)
    expect((await validity('serveur'))?.state).toBe('certificate')
    await db.pool.query(`UPDATE findings SET secret_validity = jsonb_set(secret_validity, '{expires_at}', '"2020-01-01T00:00:00Z"') WHERE id = $1`, [ids.serveur])
    expect(await validity('expire')).toEqual({ state: 'expires', expires_at: '2020-01-01T00:00:00Z' })
    expect(await validity('faux')).toEqual({ state: 'checksum-bad', expires_at: null })
    for (const n of ['cle', 'ancien', 'code']) expect(await validity(n)).toBeNull()
    const f = (await getFinding(db.pool, ids.expire!))!
    expect([f.severity, f.status, f.secret_state]).toEqual(['high', 'new', 'to-revoke'])

    const titles = async (group: 'usable' | 'unusable' | 'unknown') =>
      (await listFindings(db.pool, { validity: group, limit: 50, offset: 0 })).items.map(x => x.title).sort((a, b) => a.localeCompare(b))
    expect(await titles('unusable')).toEqual(['expire', 'faux'])
    expect(await titles('usable')).toEqual(['futur'])
    expect(await titles('unknown')).toEqual(['ancien', 'cle', 'serveur'])
  })

  it('module absent, en échec ou sortie illisible : la conclusion d’avant est retirée, sauf pour un secret de l’historique', async () => {
    for (const [n, m, body] of [[2, null, undefined], [3, 'error', undefined], [4, 'ok', '{'], [5, 'ok', '{"runs": []}']] as const) {
      const id = await scan(n, m, body)
      await db.pool.query(`UPDATE findings SET secret_validity = '{"state": "no-expiry", "expires_at": null}' WHERE id = ANY($1::uuid[])`, [[ids.expire, ids.ancien]])
      await link(id)
      expect(await recordSecretValidity(db.pool, { scanId: id, projectId, scansDir })).toBe(0)
      expect(await validity('expire')).toBeNull()
      expect(await validity('ancien')).toEqual({ state: 'no-expiry', expires_at: null })
    }
    const doc = recorded()
    doc.runs[0]!.results = doc.runs[0]!.results.slice(1)
    const id = await scan(6, 'ok', JSON.stringify(doc))
    await link(id)
    await recordSecretValidity(db.pool, { scanId: id, projectId, scansDir })
    expect(await validity('expire')).toBeNull()
    expect(await validity('ancien')).toEqual({ state: 'no-expiry', expires_at: null })
  })
})
