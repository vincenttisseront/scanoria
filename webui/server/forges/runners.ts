// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.9 (chantier D, § 8) : appels de forge propres aux runners CI, en ajout au
// client du contrat 30. Lecture de la visibilité d'une portée (GitHub : dépôts
// privés seulement), jeton d'enregistrement Forgejo, jobs récents et retrait
// d'un runner auprès de la forge quand elle le permet. Aucun jeton n'est rendu
// ni journalisé ; délais, tailles et redirections sont ceux de http.ts.

import { ForgeError, forgeGetJson, forgeSend, type ForgeRequest } from './http'
import { encodePath, type ForgeAccess } from './types'
import { githubApiBase } from './github'
import { RUNNER_SCOPE_RE, RUNNER_TOKEN_RE, type RunnerJob } from '#shared/runners'

function scopeParts(scope: string): { owner: string, repo: string | null } {
  if (!RUNNER_SCOPE_RE.test(scope) || scope.split('/').some(s => s === '.' || s === '..')) throw new ForgeError('E_FORGE_INPUT')
  const [owner, repo] = scope.split('/')
  return { owner: owner!, repo: repo ?? null }
}

function access(a: ForgeAccess): { api: string, req: ForgeRequest } {
  if (a.kind === 'github') {
    return {
      api: githubApiBase(a.base_url),
      req: { token: a.token, authScheme: 'Bearer', accept: 'application/vnd.github+json', headers: { 'x-github-api-version': '2022-11-28' } },
    }
  }
  if (a.kind === 'forgejo') return { api: `${a.base_url}/api/v1`, req: { token: a.token, authScheme: 'token' } }
  throw new ForgeError('E_FORGE_UNSUPPORTED')
}

function base(a: ForgeAccess, scope: string): string {
  const { api } = access(a)
  const { owner, repo } = scopeParts(scope)
  return repo ? `${api}/repos/${encodePath(`${owner}/${repo}`)}` : `${api}/orgs/${encodeURIComponent(owner)}`
}

export type Visibility = 'private' | 'public'

/**
 * Visibilité d'une portée : un dépôt (champ private), ou une organisation
 * (« public » dès qu'elle contient un dépôt public). Toute réponse inattendue
 * lève une erreur : l'appelant refuse alors (échec fermé).
 */
export async function scopeVisibility(a: ForgeAccess, scope: string): Promise<Visibility> {
  const { req } = access(a)
  const { repo } = scopeParts(scope)
  if (repo) {
    const { data } = await forgeGetJson<{ private?: unknown, visibility?: unknown }>(base(a, scope), req)
    if (typeof data?.private !== 'boolean') throw new ForgeError('E_FORGE_RESPONSE')
    return data.private && data.visibility !== 'public' ? 'private' : 'public'
  }
  const url = a.kind === 'github' ? `${base(a, scope)}/repos?type=public&per_page=1` : `${base(a, scope)}/repos?limit=50`
  const { data } = await forgeGetJson<unknown>(url, req)
  if (!Array.isArray(data)) throw new ForgeError('E_FORGE_RESPONSE')
  const anyPublic = data.some(r => !(r && typeof r === 'object' && (r as { private?: unknown }).private === true))
  return anyPublic ? 'public' : 'private'
}

/** Jeton d'enregistrement Forgejo (dépôt ou organisation), avec le jeton de la forge. */
export async function forgejoRegistrationToken(a: ForgeAccess, scope: string): Promise<string> {
  if (a.kind !== 'forgejo') throw new ForgeError('E_FORGE_UNSUPPORTED')
  const { req } = access(a)
  const { data } = await forgeGetJson<{ token?: unknown }>(`${base(a, scope)}/actions/runners/registration-token`, req)
  const token = data?.token
  if (typeof token !== 'string' || !RUNNER_TOKEN_RE.test(token)) throw new ForgeError('E_FORGE_RESPONSE')
  return token
}

const RUNNER_NAME_RE = /^scanoria-[0-9a-f]{8}(-[0-9]{1,12})?$/

/**
 * Retire de la forge les runners nommés « scanoria-<8 premiers caractères> »
 * (et leurs variantes éphémères) de cette portée. Sans effet si la forge ne
 * l'expose pas (404, 405) : le helper ferme de toute façon l'accès local.
 */
export async function removeForgeRunners(a: ForgeAccess, scope: string, registrationId: string): Promise<number> {
  const { req } = access(a)
  const prefix = `scanoria-${registrationId.slice(0, 8)}`
  let list: unknown
  try {
    list = (await forgeGetJson<unknown>(`${base(a, scope)}/actions/runners?per_page=100&limit=50`, req)).data
  }
  catch (err) {
    if (err instanceof ForgeError && (err.status === 404 || err.status === 405)) return 0
    throw err
  }
  const runners = Array.isArray((list as { runners?: unknown })?.runners) ? (list as { runners: unknown[] }).runners : Array.isArray(list) ? list : []
  let n = 0
  for (const r of runners as { id?: unknown, name?: unknown }[]) {
    if (typeof r?.name !== 'string' || !RUNNER_NAME_RE.test(r.name) || !r.name.startsWith(prefix)) continue
    if (typeof r.id !== 'number' || !Number.isSafeInteger(r.id) || r.id <= 0) continue
    await forgeSend(`${base(a, scope)}/actions/runners/${r.id}`, req, { method: 'DELETE', allowStatus: [404] })
    n++
  }
  return n
}

const JOB_STATUS_RE = /^[a-z_]{1,32}$/

/** Jobs récents d'un dépôt (GitHub : runs ; Forgejo : tâches Actions), dix au plus. */
export async function recentJobs(a: ForgeAccess, scope: string): Promise<RunnerJob[]> {
  const { req } = access(a)
  const { repo } = scopeParts(scope)
  if (!repo) return []
  const url = a.kind === 'github' ? `${base(a, scope)}/actions/runs?per_page=10` : `${base(a, scope)}/actions/tasks?limit=10`
  const { data } = await forgeGetJson<{ workflow_runs?: unknown }>(url, req)
  const items = Array.isArray(data?.workflow_runs) ? data.workflow_runs as Record<string, unknown>[] : []
  return items.slice(0, 10).flatMap((r): RunnerJob[] => {
    const id = typeof r.id === 'number' || typeof r.id === 'string' ? String(r.id) : null
    if (!id || !/^[0-9]{1,20}$/.test(id)) return []
    const rawStatus = typeof r.conclusion === 'string' && r.conclusion ? r.conclusion : r.status
    const status = typeof rawStatus === 'string' && JOB_STATUS_RE.test(rawStatus) ? rawStatus : 'unknown'
    const name = [r.display_title, r.name, r.workflow_id].find(v => typeof v === 'string' && v) as string | undefined
    const url = typeof r.html_url === 'string' ? r.html_url : typeof r.url === 'string' ? r.url : null
    const created = typeof r.created_at === 'string' ? r.created_at : typeof r.run_started_at === 'string' ? r.run_started_at : null
    return [{
      id,
      name: (name ?? `#${id}`).slice(0, 200),
      status,
      url: url && /^https:\/\/[^\s"<>]{1,500}$/.test(url) ? url : null,
      created_at: created && /^[0-9]{4}-[0-9]{2}-[0-9]{2}T/.test(created) ? created.slice(0, 25) : null,
    }]
  })
}
