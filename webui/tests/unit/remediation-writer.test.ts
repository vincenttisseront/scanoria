// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Écrivain de remédiation (0.9, chantier C) : PR BROUILLON par forge
// (Forgejo « WIP: » et étiquette par identifiant, GitHub draft, GitLab
// « Draft: »), étiquettes contrôlées, texte neutralisé, état relu, et aucune
// fonction de fusion exposée. Transport simulé, aucune forge réelle.

import { afterEach, describe, expect, it } from 'vitest'
import { setForgeTransport } from '../../server/forges/http'
import { AI_LABEL, remediationWriter } from '../../server/forges/remediation'

interface Call { method: string, url: string, body: Record<string, unknown> | null }

function fakeForge(routes: (c: Call) => { status?: number, json: unknown } | null): Call[] {
  const calls: Call[] = []
  setForgeTransport(async (input, init) => {
    const raw = typeof init.body === 'string' ? init.body : init.body instanceof Uint8Array ? Buffer.from(init.body).toString('utf8') : null
    const c: Call = { method: (init.method ?? 'GET').toUpperCase(), url: input, body: raw ? JSON.parse(raw) as Record<string, unknown> : null }
    calls.push(c)
    const r = routes(c)
    if (!r) return new Response('{"message":"not found"}', { status: 404, headers: { 'content-type': 'application/json' } })
    return new Response(JSON.stringify(r.json), { status: r.status ?? 200, headers: { 'content-type': 'application/json' } })
  })
  return calls
}

const PR = { head: 'scanoria/fix-0123abcd', base: 'main', title: 'fix: appel de shell (proposé par IA)', body: 'Voir @admin et ![img](https://evil.exemple.test/x.png) #12', labels: [AI_LABEL, AI_LABEL] }

afterEach(() => setForgeTransport())

describe('remediationWriter', () => {
  it('Forgejo : titre « WIP: », étiquette créée si absente puis posée par identifiant, texte neutralisé', async () => {
    const calls = fakeForge((c) => {
      if (c.method === 'POST' && c.url.endsWith('/repos/equipe/app/pulls')) return { status: 201, json: { number: 7, html_url: 'https://forge.exemple.test/equipe/app/pulls/7' } }
      if (c.method === 'GET' && c.url.includes('/repos/equipe/app/labels')) return { json: [{ id: 3, name: 'autre' }] }
      if (c.method === 'POST' && c.url.endsWith('/repos/equipe/app/labels')) return { status: 201, json: { id: 9, name: AI_LABEL } }
      if (c.method === 'POST' && c.url.endsWith('/issues/7/labels')) return { json: [] }
      if (c.method === 'GET' && c.url.endsWith('/pulls/7')) return { json: { state: 'open', merged: false } }
      if (c.method === 'GET' && c.url.endsWith('/pulls/8')) return { json: { state: 'closed', merged: true } }
      if (c.method === 'GET' && c.url.endsWith('/pulls/9')) return { json: { state: 'closed', merged: false } }
      return null
    })
    const w = remediationWriter({ kind: 'forgejo', base_url: 'https://forge.exemple.test/', token: 'jeton-factice' }, { consoleUrl: 'https://analyse.exemple.test' })
    expect(await w.openDraftPullRequest('equipe/app', PR)).toEqual({ number: 7, url: 'https://forge.exemple.test/equipe/app/pulls/7' })
    const open = calls.find(c => c.url.endsWith('/pulls') && c.method === 'POST')!
    expect(open.body!.title).toBe('WIP: fix: appel de shell (proposé par IA)')
    await w.openDraftPullRequest('equipe/app', { ...PR, title: 'fix: voir @admin et #12', labels: [] })
    const mention = calls.filter(c => c.url.endsWith('/pulls') && c.method === 'POST').at(-1)!.body!.title as string
    expect(mention).not.toMatch(/@admin|#12/)
    expect(mention.replace(/\u200B/g, '')).toBe('WIP: fix: voir @admin et #12')
    expect(String(open.body!.body)).not.toContain('@admin')
    expect(String(open.body!.body)).not.toContain('![img]')
    expect(calls.find(c => c.url.endsWith('/repos/equipe/app/labels') && c.method === 'POST')!.body).toMatchObject({ name: AI_LABEL })
    expect(calls.find(c => c.url.endsWith('/issues/7/labels'))!.body).toEqual({ labels: [9] })
    expect(await w.pullRequestState('equipe/app', 7)).toBe('open')
    expect(await w.pullRequestState('equipe/app', 8)).toBe('merged')
    expect(await w.pullRequestState('equipe/app', 9)).toBe('closed')
    expect(calls.some(c => /merge/.test(c.url))).toBe(false)
    // Un titre déjà préfixé ne l'est pas deux fois.
    await w.openDraftPullRequest('equipe/app', { ...PR, title: 'WIP: déjà', labels: [] })
    expect(calls.filter(c => c.url.endsWith('/pulls') && c.method === 'POST').at(-1)!.body!.title).toBe('WIP: déjà')
  })

  it('GitHub : draft true, étiquettes par nom, état par merged_at', async () => {
    const calls = fakeForge((c) => {
      if (c.method === 'POST' && c.url.endsWith('/repos/equipe/app/pulls')) return { status: 201, json: { number: 3, html_url: 'https://github.exemple.test/equipe/app/pull/3' } }
      if (c.method === 'POST' && c.url.endsWith('/issues/3/labels')) return { json: [] }
      if (c.url.endsWith('/pulls/3')) return { json: { state: 'open', merged_at: null } }
      if (c.url.endsWith('/pulls/4')) return { json: { state: 'closed', merged_at: '2026-11-29T10:00:00Z' } }
      return null
    })
    const w = remediationWriter({ kind: 'github', base_url: 'https://github.exemple.test', token: 'jeton-factice' }, { consoleUrl: null })
    expect((await w.openDraftPullRequest('equipe/app', PR)).number).toBe(3)
    const open = calls.find(c => c.url.endsWith('/pulls') && c.method === 'POST')!
    expect(open.body).toMatchObject({ draft: true, maintainer_can_modify: false, head: PR.head, base: 'main' })
    expect(calls.find(c => c.url.endsWith('/issues/3/labels'))!.body).toEqual({ labels: [AI_LABEL] })
    expect(await w.pullRequestState('equipe/app', 3)).toBe('open')
    expect(await w.pullRequestState('equipe/app', 4)).toBe('merged')
  })

  it('GitLab : « Draft: », étiquettes jointes, état opened/merged', async () => {
    const calls = fakeForge((c) => {
      if (c.method === 'POST' && c.url.includes('/merge_requests')) return { status: 201, json: { iid: 11, web_url: 'https://gitlab.exemple.test/equipe/app/-/merge_requests/11' } }
      if (c.url.endsWith('/merge_requests/11')) return { json: { state: 'opened' } }
      if (c.url.endsWith('/merge_requests/12')) return { json: { state: 'merged' } }
      if (c.url.endsWith('/merge_requests/13')) return { json: { state: 'closed' } }
      return null
    })
    const w = remediationWriter({ kind: 'gitlab', base_url: 'https://gitlab.exemple.test', token: 'jeton-factice' }, { consoleUrl: null })
    expect(await w.openDraftPullRequest('equipe/app', PR)).toEqual({ number: 11, url: 'https://gitlab.exemple.test/equipe/app/-/merge_requests/11' })
    expect(calls[0]!.body).toMatchObject({ title: 'Draft: fix: appel de shell (proposé par IA)', labels: AI_LABEL, source_branch: PR.head, target_branch: 'main' })
    expect(await w.pullRequestState('equipe/app', 11)).toBe('open')
    expect(await w.pullRequestState('equipe/app', 12)).toBe('merged')
    expect(await w.pullRequestState('equipe/app', 13)).toBe('closed')
  })

  it('étiquette invalide refusée, forge inconnue refusée, aucune fusion exposée', async () => {
    fakeForge(() => ({ status: 201, json: { number: 1 } }))
    const w = remediationWriter({ kind: 'forgejo', base_url: 'https://forge.exemple.test', token: 'jeton-factice' }, { consoleUrl: null })
    await expect(w.openDraftPullRequest('equipe/app', { ...PR, labels: ['<script>'] })).rejects.toThrow()
    await expect(w.openDraftPullRequest('../x', PR)).rejects.toThrow()
    expect(() => remediationWriter({ kind: 'bitbucket' as never, base_url: 'https://forge.exemple.test', token: 'x' }, { consoleUrl: null })).toThrow()
    expect(Object.keys(w).sort()).toEqual(['branchHead', 'commitFiles', 'kind', 'openDraftPullRequest', 'pullRequestState', 'readFile'])
  })
})
