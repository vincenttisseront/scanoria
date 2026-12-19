// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (W11) : alertes de sécurité des forges, en lecture seule. Alertes
// Dependabot (pagination par curseur, page suivante seulement vers la même
// API), vulnérabilités GitLab (GraphQL ; champ absent = non disponible),
// Forgejo sans appel ; identifiants d'avis normalisés ; refus de la forge →
// « droit manquant », jamais le message brut ; aucune écriture dans la forge.

import { afterEach, describe, expect, it } from 'vitest'
import { setForgeTransport } from '../../server/forges/http'
import { advisoryIds, dependabotAlert, gitlabVulnerability, nextLink, readForgeAlerts } from '../../server/forges/alerts'
import { GITHUB_APP_PERMISSIONS } from '../../server/forges/apps'
import { fakeToken } from '../helpers/fake-forge'

interface Call { method: string, url: string, body: unknown }
function fake(reply: (call: Call) => [number, unknown, Record<string, string>?]) {
  const calls: Call[] = []
  setForgeTransport(async (url, init) => {
    const raw = typeof init.body === 'string' ? init.body : init.body instanceof Uint8Array ? Buffer.from(init.body).toString('utf8') : null
    const call = { method: (init.method ?? 'GET').toUpperCase(), url, body: raw ? JSON.parse(raw) as unknown : null }
    calls.push(call)
    const [status, data, headers] = reply(call)
    return new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', ...headers } })
  })
  return calls
}
afterEach(() => setForgeTransport())

const dep = (n: number, over: Record<string, unknown> = {}) => ({
  number: n, state: 'open', html_url: `https://github.com/equipe/app/security/dependabot/${n}`, created_at: '2026-12-01T08:00:00Z',
  dependency: { package: { ecosystem: 'npm', name: 'minimist' }, manifest_path: 'package-lock.json' },
  security_advisory: { ghsa_id: 'GHSA-XVCH-5GV4-984H', cve_id: 'cve-2021-44906', identifiers: [{ type: 'GHSA', value: 'GHSA-xvch-5gv4-984h' }], summary: 'Prototype pollution\u0007', severity: 'critical' },
  security_vulnerability: { severity: 'critical', first_patched_version: { identifier: '1.2.6' } },
  ...over,
})

describe('alertes : forme', () => {
  it('identifiants normalisés, dédupliqués, inconnus écartés', () => {
    expect(advisoryIds(['GHSA-XVCH-5GV4-984H', 'cve-2021-44906', 'ghsa-xvch-5gv4-984h', 'OSV-1', 42, 'CVE-21-1'])).toEqual(['GHSA-xvch-5gv4-984h', 'CVE-2021-44906'])
  })

  it('Dependabot : alerte ouverte seulement, texte nettoyé, lien https', () => {
    expect(dependabotAlert(dep(3))).toEqual({
      source: 'dependabot', key: '3', ids: ['GHSA-xvch-5gv4-984h', 'CVE-2021-44906'], ecosystem: 'npm', package: 'minimist', manifest: 'package-lock.json',
      severity: 'critical', summary: 'Prototype pollution', url: 'https://github.com/equipe/app/security/dependabot/3', created_on: '2026-12-01T08:00:00.000Z',
    })
    expect(dependabotAlert(dep(4, { state: 'dismissed' }))).toBeNull()
    expect(dependabotAlert(dep(-1))).toBeNull()
    expect(dependabotAlert(dep(5, { security_advisory: { summary: 'x' } }))).toBeNull()
    expect(dependabotAlert(dep(6, { html_url: 'javascript:alert(1)' }))!.url).toBeNull()
    expect(dependabotAlert('x')).toBeNull()
  })

  it('GitLab : identifiant numérique, gravité inconnue → info', () => {
    expect(gitlabVulnerability({
      id: 'gid://gitlab/Vulnerability/42', title: 'minimist', severity: 'UNKNOWN', webUrl: 'https://gitlab.exemple.test/g/app/-/security/vulnerabilities/42',
      identifiers: [{ externalType: 'cve', externalId: 'CVE-2021-44906', name: 'CVE-2021-44906' }, { externalType: 'gemnasium', externalId: 'x', name: 'Gemnasium-1' }],
      location: { file: 'package-lock.json', dependency: { version: '1.2.5', package: { name: 'minimist' } } },
    })).toMatchObject({ source: 'gitlab', key: '42', ids: ['CVE-2021-44906'], severity: 'info', package: 'minimist', manifest: 'package-lock.json' })
    expect(gitlabVulnerability({ id: 'gid://gitlab/Other/1', identifiers: [{ externalId: 'CVE-2021-44906' }], location: { dependency: { package: { name: 'x' } } } })).toBeNull()
  })

  it('page suivante : même API et même point d’accès seulement', () => {
    const api = 'https://api.github.com'
    expect(nextLink('<https://api.github.com/repositories/9/dependabot/alerts?after=abc>; rel="next", <x>; rel="last"', api)).toBe('https://api.github.com/repositories/9/dependabot/alerts?after=abc')
    expect(nextLink('<https://piege.exemple.test/repos/a/b/dependabot/alerts?after=1>; rel="next"', api)).toBeNull()
    expect(nextLink('<https://api.github.com/user/repos>; rel="next"', api)).toBeNull()
    expect(nextLink('<https://forge.exemple.test/other/repos/a/b/dependabot/alerts>; rel="next"', 'https://forge.exemple.test/api/v3')).toBeNull()
    expect(nextLink(null, api)).toBeNull()
  })

  it('application GitHub : alertes Dependabot en lecture seule demandées', () => {
    expect(GITHUB_APP_PERMISSIONS.vulnerability_alerts).toBe('read')
  })
})

describe('alertes : lecture', () => {
  it('GitHub : deux pages par curseur, GET seulement', async () => {
    const calls = fake((c) => {
      if (c.url.includes('after=p2')) return [200, [dep(2)]]
      return [200, [dep(1), dep(9, { state: 'fixed' })], { link: '<https://api.github.com/repositories/9/dependabot/alerts?state=open&per_page=100&after=p2>; rel="next"' }]
    })
    const r = await readForgeAlerts({ kind: 'github', base_url: 'https://github.com', token: fakeToken() }, 'equipe/app')
    expect(r).toMatchObject({ state: 'ok', truncated: false })
    expect(r.alerts.map(a => a.key)).toEqual(['1', '2'])
    expect(calls.map(c => c.method)).toEqual(['GET', 'GET'])
    expect(calls[0]!.url).toBe('https://api.github.com/repos/equipe/app/dependabot/alerts?state=open&per_page=100')
  })

  it('GitHub : 403 → droit manquant ; 404 → introuvable ; 5 pages au plus', async () => {
    fake(() => [403, { message: 'Resource not accessible by integration <script>' }])
    expect(await readForgeAlerts({ kind: 'github', base_url: 'https://github.com', token: fakeToken() }, 'equipe/app'))
      .toEqual({ state: 'permission-missing', detail: 'E_FORGE_AUTH (403)', alerts: [], truncated: false })
    fake(() => [404, {}])
    expect((await readForgeAlerts({ kind: 'github', base_url: 'https://github.com', token: fakeToken() }, 'equipe/app')).state).toBe('unavailable')
    let n = 0
    fake(() => [200, [dep(++n)], { link: `<https://api.github.com/repositories/9/dependabot/alerts?after=${n}>; rel="next"` }])
    const r = await readForgeAlerts({ kind: 'github', base_url: 'https://github.com', token: fakeToken() }, 'equipe/app')
    expect(r.alerts).toHaveLength(5)
    expect(r.truncated).toBe(true)
  })

  it('GitLab : requête GraphQL de lecture ; champ absent → non disponible', async () => {
    const calls = fake(() => [200, { data: { project: { vulnerabilities: { pageInfo: { hasNextPage: false }, nodes: [
      { id: 'gid://gitlab/Vulnerability/7', title: 't', severity: 'HIGH', identifiers: [{ externalId: 'CVE-2021-44906' }], location: { dependency: { package: { name: 'minimist' } } } },
    ] } } } }])
    const access = { kind: 'gitlab' as const, base_url: 'https://gitlab.exemple.test', token: fakeToken() }
    const r = await readForgeAlerts(access, 'groupe/app')
    expect(r).toMatchObject({ state: 'ok', alerts: [{ key: '7', severity: 'high' }] })
    expect(calls[0]!.url).toBe('https://gitlab.exemple.test/api/graphql')
    expect(calls[0]!.body).toMatchObject({ variables: { fullPath: 'groupe/app', after: null } })
    expect(String((calls[0]!.body as { query: string }).query)).not.toMatch(/mutation/i)
    fake(() => [200, { data: { project: { vulnerabilities: null } }, errors: [{ message: 'Field requires Ultimate' }] }])
    expect(await readForgeAlerts(access, 'groupe/app')).toEqual({ state: 'unsupported', detail: 'graphql-error', alerts: [], truncated: false })
    fake(() => [200, { data: { project: null } }])
    expect((await readForgeAlerts(access, 'groupe/app')).state).toBe('unavailable')
  })

  it('Forgejo : non pris en charge, sans appel ; sans jeton : droit manquant', async () => {
    const calls = fake(() => [500, {}])
    expect((await readForgeAlerts({ kind: 'forgejo', base_url: 'https://forge.exemple.test', token: fakeToken() }, 'equipe/app')).state).toBe('unsupported')
    expect((await readForgeAlerts({ kind: 'github', base_url: 'https://github.com', token: null }, 'equipe/app')).state).toBe('permission-missing')
    expect(calls).toHaveLength(0)
  })
})
