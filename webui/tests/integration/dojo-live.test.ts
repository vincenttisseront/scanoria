// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Volet console de tests/b47-live.sh (0.10, chantier B) contre un VRAI
// DefectDojo installé et mis en service par le helper : le jeton « dojo-token »
// rangé chiffré par la mise en service dans la base de la console
// (SCANORIA_B47_DB) est relu avec la clé de la console, puis une analyse
// terminée est exportée (produit, engagement, import « Generic Findings
// Import »), relue par l'API de DefectDojo : résultats présents, aucune valeur
// de secret. Le proxy TLS de l'appliance n'existe pas sur la machine de test :
// le transport parle au port publié sur la boucle locale (en clair, tests
// seulement), le client et la logique d'export restent ceux de la console.
// Sauté hors de b47-live (SCANORIA_B47_DOJO_PORT).

import { randomBytes } from 'node:crypto'
import { request } from 'node:http'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import type { DojoTransport } from '../../server/dojo/client'
import { enqueueDojoExport, exportPass, resolveTarget, type ModuleView } from '../../server/dojo/export'

const DB = process.env.SCANORIA_B47_DB ?? ''
const PORT = Number(process.env.SCANORIA_B47_DOJO_PORT ?? 0)
const HOST = 'defectdojo.analyse.exemple.test'
const ACTIVE: ModuleView = { installed: true, active: true, exportEnabled: true, url: `https://${HOST}` }

/** Transport de test : même requête, envoyée au port local du module (marquée HTTPS comme par le proxy). */
const loopback: DojoTransport = (url, init) => new Promise((resolve, reject) => {
  const req = request({
    host: '127.0.0.1', port: PORT, method: init.method, path: url.pathname + url.search,
    headers: { ...init.headers, 'host': HOST, 'x-forwarded-proto': 'https' }, timeout: init.timeoutMs,
  }, (res) => {
    const chunks: Buffer[] = []
    res.on('data', (c: Buffer) => chunks.push(c))
    res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks) }))
  })
  req.on('error', reject)
  req.end(init.body)
})

async function api<T>(token: string, path: string): Promise<T> {
  const res = await loopback(new URL(path, `https://${HOST}`), { method: 'GET', headers: { authorization: `Token ${token}`, accept: 'application/json' }, timeoutMs: 60_000 })
  expect(res.status, path).toBe(200)
  return JSON.parse(res.body.toString('utf8')) as T
}

describe.skipIf(!DB || !PORT)('DefectDojo réel de b47-live', () => {
  let pool: pg.Pool

  beforeAll(() => {
    pool = new pg.Pool({ connectionString: DB, max: 4 })
  })
  afterAll(async () => {
    await pool?.end()
  })

  it('jeton rangé par la mise en service, export d\'une analyse, relu dans DefectDojo', async () => {
    const target = await resolveTarget(pool, { module: ACTIVE, transport: loopback })
    expect(target, 'jeton dojo-token rangé et lisible avec la clé de la console').not.toBeNull()
    const project = (await pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id, default_branch)
       VALUES ('dojo-live', 'Dojo live', 'git', 'https://forge.exemple.test/equipe/dojo.git', (SELECT id FROM profiles WHERE slug = 'rapide'),
               (SELECT id FROM gates WHERE slug = 'defaut'), 'main') RETURNING id::text`)).rows[0]!.id
    const scan = (await pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, verdict, finished_at)
       VALUES ($1, 1, 'manual', 50, 'main', $2, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'),
               'done', 'failed', now() - interval '1 hour') RETURNING id::text`, [project, randomBytes(20).toString('hex')])).rows[0]!.id
    const leaked = `scn_${randomBytes(20).toString('hex')}`
    const rows: [string, string, string, string, string | null, string | null][] = [
      ['gitleaks', 'generic-api-key', 'secrets', 'critical', `jeton ${leaked}`, 'generic-api-key'],
      ['trivy', 'CVE-2021-44906', 'sca', 'critical', 'minimist 1.2.5 : pollution de prototype', null],
      ['grype', 'GHSA-xvch-5gv4-984h', 'sca', 'high', 'minimist vulnérable', null],
    ]
    for (const [tool, rule, category, severity, message, secret] of rows) {
      const f = (await pool.query<{ id: string }>(
        `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, message, path, status, secret_type, vuln_ids, package)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'package-lock.json', 'new', $9, $10, $11) RETURNING id::text`,
        [project, randomBytes(32).toString('hex'), tool, rule, category, severity, `${tool} : ${rule}`, message, secret,
          category === 'sca' ? ['CVE-2021-44906'] : [], category === 'sca' ? { ecosystem: 'npm', name: 'minimist', version: '1.2.5', fixed: ['1.2.6'] } : null])).rows[0]!.id
      await pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scan, f])
    }
    expect(await enqueueDojoExport(pool, scan, { module: ACTIVE })).toBe(true)
    expect(await exportPass(pool, { target, log: m => console.warn(m) })).toEqual({ sent: 1, failed: 0 })
    const exp = (await pool.query<{ status: string, product_id: string, engagement_id: string }>(
      'SELECT status, product_id::text, engagement_id::text FROM defectdojo_exports WHERE scan_id = $1', [scan])).rows[0]!
    expect(exp.status).toBe('sent')

    const token = target!.token
    const product = await api<{ name: string }>(token, `/api/v2/products/${exp.product_id}/`)
    expect(product.name).toBe('dojo-live')
    const tests = await api<{ count: number, results: { id: number }[] }>(token, `/api/v2/tests/?engagement=${exp.engagement_id}`)
    expect(tests.count).toBe(1)
    const findings = await api<{ count: number, results: Record<string, unknown>[] }>(token, `/api/v2/findings/?test=${tests.results[0]!.id}&limit=100`)
    expect(findings.count).toBe(3)
    expect(JSON.stringify(findings.results)).not.toContain(leaked)
    expect(findings.results.map(f => f.severity).sort((a, b) => String(a).localeCompare(String(b)))).toEqual(['Critical', 'Critical', 'High'])
  })
})
