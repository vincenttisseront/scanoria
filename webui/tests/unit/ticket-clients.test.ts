// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Clients de tickets (0.9, chantier B : H9, contrat 44) : Forgejo, GitHub,
// GitLab et Jira contre de faux serveurs en mémoire. Textes neutralisés une
// seule fois, recherche par repère sans syntaxe de requête, jamais d'état
// écrit (l'appliance ne ferme aucun ticket), réponses piégées refusées.

import { afterEach, describe, expect, it } from 'vitest'
import { setForgeTransport } from '../../server/forges/http'
import { assignableLogins, forgeTicketClient } from '../../server/forges/tickets'
import { jiraClient, MAX_JIRA_RESPONSE } from '../../server/tickets/jira'
import { ticketTitle } from '../../server/tickets/client'
import { fakeToken } from '../helpers/fake-forge'

interface Call { method: string, url: string, body: Record<string, unknown> | null, auth: string | null }
type Reply = [number, unknown] | Response
type Route = [method: string, path: RegExp, reply: (call: Call) => Reply]

function fake(routes: Route[]) {
  const calls: Call[] = []
  setForgeTransport(async (url, init) => {
    const raw = typeof init.body === 'string' ? init.body : init.body instanceof Uint8Array ? Buffer.from(init.body).toString('utf8') : null
    const call = { method: (init.method ?? 'GET').toUpperCase(), url, body: raw ? JSON.parse(raw) as Record<string, unknown> : null, auth: new Headers(init.headers).get('authorization') }
    calls.push(call)
    const u = new URL(url)
    const r = routes.find(([m, p]) => m === call.method && p.test(u.pathname + u.search))
    const out = r ? r[2](call) : [404, {}] as Reply
    if (out instanceof Response) return out
    return new Response(JSON.stringify(out[1]), { status: out[0], headers: { 'content-type': 'application/json' } })
  })
  return calls
}
afterEach(() => setForgeTransport())

const CONSOLE = 'https://analyse.exemple.test'
const MARKER = 'scnf0123456789abcdef'
const HOSTILE = 'Voir @admin et #12, ![img](https://evil.exemple.test/x.png) <script>x</script>'

describe('titres et affectations', () => {
  it('titre sur une ligne, sans mention, borné', () => {
    const t = ticketTitle(`a\u202Eb\n@equipe #3 ${'x'.repeat(400)}`)
    expect(t).not.toMatch(/[\n\u202E]/)
    expect(t).toContain('@⁠equipe')
    expect(t).toContain('#⁠3')
    expect(t.length).toBeLessThanOrEqual(300)
  })
  it('affectations : comptes valides seulement, bornées', () => {
    expect(assignableLogins(['@alice', 'equipe/sec', 'bob', '../x', 'a b'])).toEqual(['alice', 'bob'])
    expect(assignableLogins(Array.from({ length: 30 }, (_, i) => `u${i}`))).toHaveLength(10)
  })
})

describe('Forgejo', () => {
  const client = () => forgeTicketClient({ kind: 'forgejo', base_url: 'https://forge.exemple.test', token: fakeToken() }, 'equipe/app', { consoleUrl: CONSOLE })

  it('création neutralisée une fois, affectation refusée retentée sans', async () => {
    let first = true
    const calls = fake([
      ['POST', /\/api\/v1\/repos\/equipe\/app\/issues$/, () => {
        if (first) {
          first = false
          return [422, { message: 'assignee' }]
        }
        return [201, { number: 7, html_url: 'https://ailleurs.exemple.test/x', state: 'open', title: 'T' }]
      }],
    ])
    const t = await client().create({ title: '@admin titre', body: HOSTILE, assignees: ['alice'] })
    expect(t).toEqual({ externalId: '7', url: 'https://forge.exemple.test/equipe/app/issues/7', state: 'open', title: 'T' })
    expect(calls).toHaveLength(2)
    expect(calls[0]!.body).toHaveProperty('assignees', ['alice'])
    expect(calls[1]!.body).not.toHaveProperty('assignees')
    const body = calls[1]!.body!.body as string
    expect(body).not.toContain('<script>')
    expect(body).not.toMatch(/(^|[^⁠])@admin/)
    expect(body).not.toContain('](https://evil')
    expect(calls[0]!.auth).toMatch(/^token /)
    // Jamais d'état dans ce qui est écrit.
    for (const c of calls) expect(c.body).not.toHaveProperty('state')
  })

  it('erreur de création autre que l\'affectation : aucun réessai', async () => {
    const calls = fake([['POST', /\/issues$/, () => [500, {}]]])
    await expect(client().create({ title: 'T', body: 'b', assignees: ['alice'] })).rejects.toThrow()
    expect(calls).toHaveLength(1)
  })

  it('lecture : ticket fermé, PR jamais confondue, absent', async () => {
    fake([
      ['GET', /\/issues\/3$/, () => [200, { number: 3, state: 'closed', title: 'x' }]],
      ['GET', /\/issues\/4$/, () => [200, { number: 4, state: 'open', title: 'x', pull_request: {} }]],
    ])
    expect((await client().get('3'))?.state).toBe('closed')
    expect(await client().get('4')).toBeNull()
    expect(await client().get('5')).toBeNull()
    await expect(client().get('1/../2')).rejects.toThrow()
  })

  it('recherche par repère : aucune syntaxe de requête, PR écartées', async () => {
    const calls = fake([['GET', /\/issues\?state=open&type=issues&q=/, () => [200, [{ number: 1, title: 'a' }, { number: 2, pull_request: {} }, { number: 'x' }]]]])
    expect((await client().search(MARKER)).map(t => t.externalId)).toEqual(['1'])
    expect(calls[0]!.url).toContain(`q=${MARKER}`)
    await expect(client().search('a b" OR 1')).rejects.toThrow()
  })

  it('commentaire neutralisé et mise à jour sans état', async () => {
    const calls = fake([
      ['POST', /\/issues\/3\/comments$/, () => [201, {}]],
      ['PATCH', /\/issues\/3$/, () => [200, {}]],
    ])
    await client().comment('3', HOSTILE)
    await client().update('3', { title: 'T', body: 'b' })
    expect(calls[0]!.body!.body).not.toContain('<script>')
    expect(Object.keys(calls[1]!.body!).sort((a, b) => a.localeCompare(b))).toEqual(['body', 'title'])
  })
})

describe('GitHub', () => {
  const client = () => forgeTicketClient({ kind: 'github', base_url: 'https://github.com', token: fakeToken() }, 'equipe/app', { consoleUrl: CONSOLE })
  it('création, recherche limitée au dépôt et aux tickets ouverts', async () => {
    const calls = fake([
      ['POST', /^\/repos\/equipe\/app\/issues$/, () => [201, { number: 9, html_url: 'https://github.com/equipe/app/issues/9', title: 'T' }]],
      ['GET', /^\/search\/issues\?/, () => [200, { items: [{ number: 9, title: 'T' }] }]],
    ])
    expect((await client().create({ title: 'T', body: 'b' })).url).toBe('https://github.com/equipe/app/issues/9')
    expect(await client().search(MARKER)).toHaveLength(1)
    const q = new URL(calls[1]!.url).searchParams.get('q')
    expect(q).toBe(`${MARKER} repo:equipe/app is:issue is:open in:body`)
    expect(calls[0]!.auth).toMatch(/^Bearer /)
  })
})

describe('GitLab', () => {
  const client = () => forgeTicketClient({ kind: 'gitlab', base_url: 'https://gitlab.exemple.test', token: fakeToken() }, 'equipe/app', { consoleUrl: CONSOLE })
  it('création, notes, lecture, recherche', async () => {
    const calls = fake([
      ['POST', /\/projects\/equipe%2Fapp\/issues$/, () => [201, { iid: 4, web_url: 'https://gitlab.exemple.test/equipe/app/-/issues/4', state: 'opened', title: 'T' }]],
      ['POST', /\/issues\/4\/notes$/, () => [201, {}]],
      ['GET', /\/issues\/4$/, () => [200, { iid: 4, state: 'closed', title: 'T' }]],
      ['GET', /\/issues\?state=opened/, () => [200, [{ iid: 4, title: 'T' }]]],
    ])
    const c = client()
    const t = await c.create({ title: 'T', body: HOSTILE, assignees: ['alice'] })
    expect(t).toMatchObject({ externalId: '4', state: 'open' })
    expect(calls[0]!.body).not.toHaveProperty('assignee_ids')
    expect(calls[0]!.body!.description).not.toContain('<script>')
    await c.comment('4', 'ok')
    expect((await c.get('4'))?.state).toBe('closed')
    expect(await c.search(MARKER)).toHaveLength(1)
  })
})

describe('Jira (faux serveur)', () => {
  const client = (project = 'SEC') => jiraClient({ base_url: 'https://jira.exemple.test', token: fakeToken(), project, consoleUrl: CONSOLE })

  it('création en balisage Jira neutralisé, clé du projet seulement', async () => {
    const calls = fake([['POST', /\/rest\/api\/2\/issue$/, () => [201, { key: 'SEC-12' }]]])
    const t = await client().create({ title: 'Titre [lien|https://evil.exemple.test]', body: `**Gravité** : high\n\n${HOSTILE}\n\n{noformat}x{noformat}` })
    expect(t).toEqual({ externalId: 'SEC-12', url: 'https://jira.exemple.test/browse/SEC-12', state: 'open', title: expect.any(String) })
    const fields = calls[0]!.body!.fields as { project: { key: string }, issuetype: { name: string }, description: string, summary: string }
    expect(fields.project.key).toBe('SEC')
    expect(fields.issuetype.name).toBe('Task')
    expect(fields.description).toContain('*Gravité*')
    expect(fields.description).not.toContain('[img|https://evil')
    expect(fields.description).not.toMatch(/\{noformat\}x\{noformat\}/)
    expect(calls[0]!.auth).toMatch(/^Bearer /)
  })

  it('clé d\'un autre projet refusée, projet invalide refusé', async () => {
    fake([['POST', /\/issue$/, () => [201, { key: 'AUTRE-1' }]], ['GET', /\/issue\/SEC-1/, () => [200, { key: 'AUTRE-1' }]]])
    await expect(client().create({ title: 'T', body: 'b' })).rejects.toThrow()
    await expect(client().get('SEC-1')).rejects.toThrow()
    expect(() => client('sec" OR 1')).toThrow()
    await expect(client().get('SEC-1; DROP')).rejects.toThrow()
  })

  it('état : catégorie « done » = fermé ; absent = null', async () => {
    fake([['GET', /\/issue\/SEC-2\?fields=summary,status$/, () => [200, { key: 'SEC-2', fields: { summary: 'x', status: { statusCategory: { key: 'done' } } } }]]])
    expect((await client().get('SEC-2'))?.state).toBe('closed')
    expect(await client().get('SEC-3')).toBeNull()
  })

  it('recherche JQL bâtie sur la clé validée et le repère', async () => {
    const calls = fake([['POST', /\/search$/, () => [200, { issues: [{ key: 'SEC-2', fields: { summary: 'x' } }, { key: 'AUTRE-9' }] }]]])
    expect((await client().search(MARKER)).map(t => t.externalId)).toEqual(['SEC-2'])
    expect(calls[0]!.body!.jql).toBe(`project = "SEC" AND statusCategory != Done AND text ~ "${MARKER}" ORDER BY created DESC`)
    await expect(client().search('x" OR project = AUTRE')).rejects.toThrow()
  })

  it('réponse trop grosse refusée', async () => {
    fake([['GET', /\/issue\/SEC-4/, () => new Response(`{"key":"SEC-4","x":"${'a'.repeat(MAX_JIRA_RESPONSE + 10)}"}`, { status: 200, headers: { 'content-type': 'application/json' } })]])
    await expect(client().get('SEC-4')).rejects.toThrow()
  })

  it('JSON invalide refusé', async () => {
    fake([['POST', /\/issue$/, () => new Response('{"key": "SEC-', { status: 201, headers: { 'content-type': 'application/json' } })]])
    await expect(client().create({ title: 'T', body: 'b' })).rejects.toThrow()
  })

  it('redirection : jamais suivie sur une écriture, ni vers une autre origine', async () => {
    const calls = fake([
      ['POST', /\/issue$/, () => new Response(null, { status: 307, headers: { location: 'https://evil.exemple.test/rest/api/2/issue' } })],
      ['GET', /\/issue\/SEC-5/, () => new Response(null, { status: 302, headers: { location: 'https://evil.exemple.test/x' } })],
    ])
    await expect(client().create({ title: 'T', body: 'b' })).rejects.toThrow()
    await expect(client().get('SEC-5')).rejects.toThrow()
    expect(calls.some(c => c.url.includes('evil.exemple.test'))).toBe(false)
  })

  it('droits du jeton', async () => {
    fake([['GET', /\/mypermissions\?/, () => [200, { permissions: { CREATE_ISSUES: { havePermission: true }, ADD_COMMENTS: { havePermission: false } } }]]])
    expect(await client().permissions()).toEqual({ create: true, comment: false, edit: false })
  })
})
