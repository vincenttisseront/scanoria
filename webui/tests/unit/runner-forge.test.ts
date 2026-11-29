// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Appels de forge des runners CI (0.9, chantier D) : visibilité d'un dépôt ou
// d'une organisation (échec fermé), jeton d'enregistrement Forgejo, retrait
// des seuls runners Scanoria de l'enregistrement, jobs récents normalisés.

import { afterEach, describe, expect, it } from 'vitest'
import { setForgeTransport } from '../../server/forges/http'
import { forgejoRegistrationToken, recentJobs, removeForgeRunners, scopeVisibility } from '../../server/forges/runners'
import type { ForgeAccess } from '../../server/forges/types'
import { fakeToken } from '../helpers/fake-forge'

const GH = { kind: 'github', base_url: 'https://github.com', token: fakeToken() } as ForgeAccess
const FJ = { kind: 'forgejo', base_url: 'https://forge.exemple.test', token: fakeToken() } as ForgeAccess
const REG = '0123abcd-0000-4000-8000-000000000000'

type Route = (url: URL, init: RequestInit) => { status?: number, body: unknown } | undefined
const calls: { method: string, url: string, auth: string | null }[] = []
function serve(route: Route) {
  setForgeTransport(async (url, init) => {
    const u = new URL(url)
    const headers = new Headers(init.headers)
    calls.push({ method: init.method ?? 'GET', url: `${u.pathname}${u.search}`, auth: headers.get('authorization') })
    const r = route(u, init) ?? { status: 404, body: { message: 'not found' } }
    return new Response(r.body === null ? null : JSON.stringify(r.body), { status: r.status ?? 200, headers: { 'content-type': 'application/json' } })
  })
}

afterEach(() => {
  setForgeTransport()
  calls.length = 0
})

describe('visibilité d’une portée', () => {
  it('dépôt GitHub : privé, public, interne compté comme public, réponse inattendue refusée', async () => {
    const repos: Record<string, unknown> = {
      '/repos/equipe/prive': { private: true, visibility: 'private' },
      '/repos/equipe/public': { private: false, visibility: 'public' },
      '/repos/equipe/bizarre': { private: true, visibility: 'public' },
      '/repos/equipe/vide': {},
    }
    serve(u => (u.pathname in repos ? { body: repos[u.pathname] } : undefined))
    expect(await scopeVisibility(GH, 'equipe/prive')).toBe('private')
    expect(await scopeVisibility(GH, 'equipe/public')).toBe('public')
    expect(await scopeVisibility(GH, 'equipe/bizarre')).toBe('public')
    await expect(scopeVisibility(GH, 'equipe/vide')).rejects.toMatchObject({ code: 'E_FORGE_RESPONSE' })
    await expect(scopeVisibility(GH, 'equipe/absent')).rejects.toBeTruthy()
    expect(calls[0]!.url).toBe('/repos/equipe/prive')
    expect(calls[0]!.auth).toBe(`Bearer ${GH.token}`)
  })

  it('organisation : publique dès qu’un dépôt public existe', async () => {
    serve((u) => {
      if (u.pathname === '/orgs/fermee/repos') return { body: [] }
      if (u.pathname === '/orgs/ouverte/repos') return { body: [{ private: false }] }
      if (u.pathname === '/api/v1/orgs/fj/repos') return { body: [{ private: true }, { private: true }] }
      if (u.pathname === '/api/v1/orgs/fj2/repos') return { body: [{ private: true }, { name: 'sans champ' }] }
      if (u.pathname === '/orgs/casse/repos') return { body: { message: 'x' } }
      return undefined
    })
    expect(await scopeVisibility(GH, 'fermee')).toBe('private')
    expect(calls.at(-1)!.url).toBe('/orgs/fermee/repos?type=public&per_page=1')
    expect(await scopeVisibility(GH, 'ouverte')).toBe('public')
    expect(await scopeVisibility(FJ, 'fj')).toBe('private')
    expect(await scopeVisibility(FJ, 'fj2')).toBe('public')
    await expect(scopeVisibility(GH, 'casse')).rejects.toMatchObject({ code: 'E_FORGE_RESPONSE' })
  })

  it('portée hostile refusée avant tout appel ; forge non prise en charge refusée', async () => {
    serve(() => ({ body: {} }))
    for (const scope of ['../x', 'a/..', 'a/b/c', 'a b', '']) await expect(scopeVisibility(GH, scope)).rejects.toMatchObject({ code: 'E_FORGE_INPUT' })
    await expect(scopeVisibility({ ...GH, kind: 'gitlab' } as ForgeAccess, 'a/b')).rejects.toMatchObject({ code: 'E_FORGE_UNSUPPORTED' })
    expect(calls).toHaveLength(0)
  })
})

describe('jeton d’enregistrement Forgejo', () => {
  it('rendu s’il a la bonne forme, refusé sinon, Forgejo seulement', async () => {
    const token = fakeToken()
    serve((u) => {
      if (u.pathname === '/api/v1/repos/equipe/app/actions/runners/registration-token') return { body: { token } }
      if (u.pathname === '/api/v1/orgs/equipe/actions/runners/registration-token') return { body: { token: 'court' } }
      return undefined
    })
    expect(await forgejoRegistrationToken(FJ, 'equipe/app')).toBe(token)
    expect(calls[0]!.auth).toBe(`token ${FJ.token}`)
    await expect(forgejoRegistrationToken(FJ, 'equipe')).rejects.toMatchObject({ code: 'E_FORGE_RESPONSE' })
    await expect(forgejoRegistrationToken(GH, 'equipe/app')).rejects.toMatchObject({ code: 'E_FORGE_UNSUPPORTED' })
  })
})

describe('retrait auprès de la forge', () => {
  it('seuls les runners de cet enregistrement sont supprimés', async () => {
    serve((u, init) => {
      if (u.pathname === '/repos/equipe/app/actions/runners' && (init.method ?? 'GET') === 'GET') {
        return {
          body: {
            runners: [
              { id: 1, name: 'scanoria-0123abcd' },
              { id: 2, name: 'scanoria-0123abcd-17' },
              { id: 3, name: 'scanoria-ffffffff' },
              { id: 4, name: 'autre' },
              { id: -1, name: 'scanoria-0123abcd' },
              { id: 'x', name: 'scanoria-0123abcd' },
            ],
          },
        }
      }
      if (init.method === 'DELETE') return { status: 204, body: null }
      return undefined
    })
    expect(await removeForgeRunners(GH, 'equipe/app', REG)).toBe(2)
    expect(calls.filter(c => c.method === 'DELETE').map(c => c.url)).toEqual(['/repos/equipe/app/actions/runners/1', '/repos/equipe/app/actions/runners/2'])
  })

  it('forge qui n’expose pas les runners : rien à faire ; autre erreur remontée', async () => {
    serve(u => (u.pathname.startsWith('/api/v1/repos/a/b') ? { status: 405, body: {} } : { status: 500, body: {} }))
    expect(await removeForgeRunners(FJ, 'a/b', REG)).toBe(0)
    await expect(removeForgeRunners(FJ, 'c/d', REG)).rejects.toBeTruthy()
  })
})

describe('jobs récents', () => {
  it('normalisés, bornés à dix, champs douteux écartés', async () => {
    const runs = Array.from({ length: 12 }, (_, i) => ({
      id: i + 1, display_title: `build ${i}`, status: 'completed', conclusion: i === 0 ? 'failure' : 'success',
      html_url: i === 1 ? 'javascript:alert(1)' : `https://github.com/equipe/app/actions/runs/${i + 1}`, created_at: '2026-11-29T08:00:00Z',
    }))
    runs.push({ id: 'x' as unknown as number, display_title: 'bad', status: 'completed', conclusion: 'success', html_url: '', created_at: 'hier' })
    serve(u => (u.pathname === '/repos/equipe/app/actions/runs' ? { body: { workflow_runs: runs } } : u.pathname === '/api/v1/repos/equipe/app/actions/tasks' ? { body: { workflow_runs: [{ id: 5, name: 'ci', status: 'Bad Status!' }] } } : undefined))
    const jobs = await recentJobs(GH, 'equipe/app')
    expect(jobs).toHaveLength(10)
    expect(jobs[0]).toEqual({ id: '1', name: 'build 0', status: 'failure', url: 'https://github.com/equipe/app/actions/runs/1', created_at: '2026-11-29T08:00:00Z' })
    expect(jobs[1]!.url).toBeNull()
    expect(await recentJobs(FJ, 'equipe/app')).toEqual([{ id: '5', name: 'ci', status: 'unknown', url: null, created_at: null }])
    expect(await recentJobs(GH, 'equipe')).toEqual([])
  })
})
