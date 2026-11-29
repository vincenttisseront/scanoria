// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Export DefectDojo (0.10, chantier B) sans base : client de l'API v2 contre
// un faux DefectDojo (nom exact, jeton, erreurs ramenées à un code), corps
// multipart, recul des relances, et résumé dédupliqué sans valeur de secret.

import { createServer } from 'node:https'
import { describe, expect, it } from 'vitest'
import { DojoClient, DojoError, loopbackTransport, multipart } from '../../server/dojo/client'
import { backoffMs, nextAttemptAt, MAX_ATTEMPTS } from '../../server/dojo/export'
import { dedupe, toGeneric, type ExportRow } from '../../server/dojo/payload'
import { fakeDojo } from '../helpers/fake-dojo'

const HOST = 'defectdojo.analyse.exemple.test'
const BASE = new URL(`https://${HOST}`)
const TOKEN = 'a'.repeat(40)

function row(over: Partial<ExportRow> = {}): ExportRow {
  return {
    id: 'f1', fingerprint: '1'.repeat(64), tool: 'trivy', rule_id: 'CVE-2026-0001', category: 'sca', severity: 'high',
    title: 'Composant vulnérable', message: 'lodash 4.17.0 est vulnérable', path: 'package-lock.json', start_line: 12,
    cwe: ['CWE-1321'], vuln_ids: ['CVE-2026-0001', 'GHSA-xxxx-yyyy-zzzz'], package: { name: 'lodash', version: '4.17.0', fixed: ['4.17.21'] },
    secret_type: null, status: 'new', correlation_key: null, is_new: true, ...over,
  }
}

const code = async (p: Promise<unknown>) => p.then(() => null, (e: unknown) => (e instanceof DojoError ? e.code : String(e)))

describe('dojo-client', () => {
  it('produit et type de produit retrouvés par nom exact, sinon créés ; engagement puis import', async () => {
    const dojo = fakeDojo(HOST, TOKEN)
    const c = new DojoClient(BASE, TOKEN, dojo.transport)
    const type = await c.ensureProductType('Scanoria')
    expect(await c.ensureProductType('Scanoria')).toBe(type)
    expect(dojo.productTypes).toHaveLength(1)
    const p1 = await c.ensureProduct('app', 'Scanoria : App', type)
    // « app-2 » contient « app » : le filtre de l'amont ne suffit pas, le nom exact décide.
    const p2 = await c.ensureProduct('app-2', 'Scanoria : App 2', type)
    expect(p2).not.toBe(p1)
    expect(await c.ensureProduct('app', 'x', type)).toBe(p1)
    const e = await c.createEngagement({ name: 'Scanoria #1', product: p1, date: '2026-11-29', description: 'd', commit: 'c'.repeat(40), branch: 'main' })
    expect(dojo.engagements[0]).toMatchObject({ product: p1, commit_hash: 'c'.repeat(40) })
    expect(await c.testCount(e)).toBe(0)
    await c.importFindings(e, '2026-11-29', Buffer.from(JSON.stringify({ findings: [{ title: 't', severity: 'High', description: 'd' }] })))
    expect(await c.testCount(e)).toBe(1)
    expect(dojo.imports[0]!.fields).toMatchObject({ scan_type: 'Generic Findings Import', engagement: String(e), active: 'true', verified: 'false', close_old_findings: 'false' })
  })

  it('erreurs : jeton refusé, envoi refusé, réponse invalide, chemin hors de l\'API', async () => {
    const dojo = fakeDojo(HOST, TOKEN)
    expect(await code(new DojoClient(BASE, 'b'.repeat(40), dojo.transport).ensureProductType('Scanoria'))).toBe('E_DOJO_AUTH')
    const c = new DojoClient(BASE, TOKEN, dojo.transport)
    expect(await code(c.createEngagement({ name: 'x', product: 999, date: '2026-11-29', description: '' }))).toBe('E_DOJO_REJECTED')
    dojo.failNext = { status: 503, count: 1 }
    expect(await code(c.ensureProductType('Scanoria'))).toBe('E_DOJO_RESPONSE')
    const garbage = new DojoClient(BASE, TOKEN, async () => ({ status: 200, body: Buffer.from('<html>') }))
    expect(await code(garbage.ensureProductType('Scanoria'))).toBe('E_DOJO_RESPONSE')
    const noId = new DojoClient(BASE, TOKEN, async () => ({ status: 201, body: Buffer.from('{"results":[],"id":"1"}') }))
    expect(await code(noId.ensureProductType('Scanoria'))).toBe('E_DOJO_RESPONSE')
    const e = new DojoError('E_DOJO_AUTH', 401)
    expect(e.message).toBe('E_DOJO_AUTH (HTTP 401)')
    expect(new DojoError('E_DOJO_RESPONSE', 500, 'POST /api/v2/engagements/').message).toBe('E_DOJO_RESPONSE (HTTP 500) [POST /api/v2/engagements/]')
  })

  it('transport épinglé : HTTPS seulement, connexion sur la boucle locale avec le nom pour le SNI', async () => {
    const t = loopbackTransport()
    await expect(t(new URL(`http${''}://${HOST}/api/v2/`), { method: 'GET', headers: {}, timeoutMs: 1000 })).rejects.toMatchObject({ code: 'E_DOJO_UNREACHABLE' })
    // Serveur TLS sans certificat valide pour ce nom : la vérification échoue, jamais de repli en clair.
    const srv = createServer({}, (_req, res) => res.end('{}'))
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const port = (srv.address() as { port: number }).port
    await expect(t(new URL(`https://${HOST}:${port}/api/v2/`), { method: 'GET', headers: {}, timeoutMs: 2000 })).rejects.toMatchObject({ code: 'E_DOJO_UNREACHABLE' })
    await new Promise(resolve => srv.close(resolve))
  })

  it('multipart : champs puis fichier, frontière aléatoire', () => {
    const a = multipart({ a: '1' }, { name: 'f.json', field: 'file', content: Buffer.from('{}') })
    const b = multipart({ a: '1' }, { name: 'f.json', field: 'file', content: Buffer.from('{}') })
    expect(a.contentType).not.toBe(b.contentType)
    const text = a.body.toString()
    expect(text).toContain('name="a"\r\n\r\n1\r\n')
    expect(text).toContain('filename="f.json"\r\nContent-Type: application/json\r\n\r\n{}\r\n')
  })

  it('recul : 1, 2, 4… minutes, plafonné à 6 heures ; 20 essais au plus', () => {
    expect(backoffMs(1)).toBe(60_000)
    expect(backoffMs(2)).toBe(120_000)
    expect(backoffMs(30)).toBe(6 * 3600_000)
    const t0 = new Date('2026-11-29T10:00:00Z')
    expect(nextAttemptAt(t0, 0)).toBe(t0.getTime())
    expect(nextAttemptAt(t0, 2)).toBe(t0.getTime() + 180_000)
    expect(MAX_ATTEMPTS).toBe(20)
  })
})

describe('dojo-payload', () => {
  it('dédupliqué : une entrée par clé de recoupement, gravité la plus haute, outils cumulés', () => {
    const groups = dedupe([
      row({ id: 'a', fingerprint: 'a'.repeat(64), tool: 'trivy', severity: 'medium', correlation_key: 'k'.repeat(64) }),
      row({ id: 'b', fingerprint: 'b'.repeat(64), tool: 'grype', severity: 'critical', correlation_key: 'k'.repeat(64) }),
      row({ id: 'c', fingerprint: 'c'.repeat(64), tool: 'osv-scanner' }),
    ])
    expect(groups).toHaveLength(2)
    expect(groups[0]).toMatchObject({ row: { id: 'b' }, tools: ['grype', 'trivy'] })
  })

  it('format générique : gravité, CWE, identifiants, composant, correctif, statut', () => {
    const f = toGeneric(row({ status: 'confirmed' }), ['trivy'], '2026-11-29')
    expect(f).toMatchObject({
      severity: 'High', cwe: 1321, vulnerability_ids: ['CVE-2026-0001', 'GHSA-xxxx-yyyy-zzzz'], component_name: 'lodash', component_version: '4.17.0',
      mitigation: 'Upgrade to 4.17.21', verified: true, active: true, false_p: false, unique_id_from_tool: '1'.repeat(64), file_path: 'package-lock.json', line: 12,
      static_finding: true, date: '2026-11-29',
    })
    expect(toGeneric(row({ status: 'false-positive', severity: 'unknown' }), ['trivy'], '2026-11-29')).toMatchObject({ false_p: true, active: false, severity: 'Info' })
    expect(toGeneric(row({ cwe: ['pas-une-cwe'], vuln_ids: ['<script>'], package: null, path: null, start_line: null }), ['x'], 'd'))
      .not.toHaveProperty('cwe')
  })

  it('secret : le message (qui peut citer un extrait) ne sort jamais', () => {
    const leaked = `scn_${'Z'.repeat(40)}`
    const f = toGeneric(row({ category: 'secrets', secret_type: 'generic-api-key', message: `jeton ${leaked} trouvé`, title: 'Secret détecté' }), ['gitleaks'], 'd')
    expect(JSON.stringify(f)).not.toContain(leaked)
    expect(f.description).toContain('generic-api-key')
    const g = toGeneric(row({ category: 'secrets', secret_type: null, message: leaked }), ['trufflehog'], 'd')
    expect(JSON.stringify(g)).not.toContain(leaked)
  })
})
