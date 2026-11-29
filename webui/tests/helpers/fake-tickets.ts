// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Faux gestionnaires de tickets en mémoire (0.9, chantier B) : tickets d'un
// dépôt Forgejo et d'un projet Jira, servis par setForgeTransport. Chaque
// appel est noté ; aucune écriture d'état n'est acceptée sans être notée,
// pour vérifier que l'appliance ne ferme jamais un ticket.

import { setForgeTransport } from '../../server/forges/http'

export interface FakeIssue { number: number, title: string, body: string, state: 'open' | 'closed', assignees: string[], comments: string[], pull?: boolean }
export interface FakeCall { method: string, path: string, body: Record<string, unknown> | null }
export interface FakeTickets {
  issues: Map<string, FakeIssue[]>
  jira: Map<string, FakeIssue & { key: string }>
  calls: FakeCall[]
  /** Statut HTTP imposé aux écritures (403 : droit manquant). */
  writeStatus: number | null
  /** Délai des créations (ms), pour les courses. */
  createDelayMs: number
}

const json = (status: number, data: unknown) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } })

export function installFakeTickets(forgeHost: string, jiraHost: string): FakeTickets {
  const s: FakeTickets = { issues: new Map(), jira: new Map(), calls: [], writeStatus: null, createDelayMs: 0 }
  setForgeTransport(async (url, init) => {
    const u = new URL(url)
    const method = (init.method ?? 'GET').toUpperCase()
    const raw = typeof init.body === 'string' ? init.body : init.body instanceof Uint8Array ? Buffer.from(init.body).toString('utf8') : null
    const body = raw ? JSON.parse(raw) as Record<string, unknown> : null
    s.calls.push({ method, path: u.pathname + u.search, body })
    if (method !== 'GET' && s.writeStatus) return json(s.writeStatus, { message: 'forbidden' })
    if (u.host === forgeHost) return forgejo(s, u, method, body)
    if (u.host === jiraHost) return jira(s, u, method, body)
    return json(404, {})
  })
  return s
}

async function forgejo(s: FakeTickets, u: URL, method: string, body: Record<string, unknown> | null): Promise<Response> {
  const m = /^\/api\/v1\/repos\/([^/]+\/[^/]+)\/issues(?:\/(\d+))?(\/comments)?$/.exec(u.pathname)
  if (u.pathname === '/api/v1/user') return json(200, { login: 'scanoria' })
  if (!m) return json(404, {})
  const repo = decodeURIComponent(m[1]!)
  const list = s.issues.get(repo) ?? []
  s.issues.set(repo, list)
  const view = (i: FakeIssue) => ({ number: i.number, title: i.title, body: i.body, state: i.state, html_url: `https://${u.host}/${repo}/issues/${i.number}`, ...(i.pull ? { pull_request: {} } : {}) })
  if (!m[2] && method === 'POST') {
    if (s.createDelayMs) await new Promise(r => setTimeout(r, s.createDelayMs))
    const i: FakeIssue = { number: list.length + 1, title: String(body?.title), body: String(body?.body), state: 'open', assignees: (body?.assignees as string[]) ?? [], comments: [] }
    list.push(i)
    return json(201, view(i))
  }
  if (!m[2] && method === 'GET') {
    const q = u.searchParams.get('q') ?? ''
    return json(200, list.filter(i => i.state === 'open' && i.body.includes(q)).map(view))
  }
  const issue = list.find(i => i.number === Number(m[2]))
  if (!issue) return json(404, {})
  if (m[3] && method === 'POST') {
    issue.comments.push(String(body?.body))
    return json(201, {})
  }
  if (method === 'GET') return json(200, view(issue))
  if (method === 'PATCH') {
    if (typeof body?.title === 'string') issue.title = body.title
    if (typeof body?.body === 'string') issue.body = body.body
    return json(200, view(issue))
  }
  return json(405, {})
}

function jira(s: FakeTickets, u: URL, method: string, body: Record<string, unknown> | null): Response {
  const view = (i: FakeIssue & { key: string }) => ({ key: i.key, fields: { summary: i.title, status: { statusCategory: { key: i.state === 'closed' ? 'done' : 'new' } } } })
  if (u.pathname === '/rest/api/2/myself') return json(200, { name: 'scanoria' })
  if (u.pathname === '/rest/api/2/issue' && method === 'POST') {
    const f = body?.fields as { project: { key: string }, summary: string, description: string }
    const key = `${f.project.key}-${s.jira.size + 1}`
    s.jira.set(key, { key, number: s.jira.size + 1, title: f.summary, body: f.description, state: 'open', assignees: [], comments: [] })
    return json(201, { key })
  }
  if (u.pathname === '/rest/api/2/search' && method === 'POST') {
    const marker = /text ~ "([a-z0-9]+)"/.exec(String(body?.jql))?.[1] ?? '\u0000'
    return json(200, { issues: [...s.jira.values()].filter(i => i.state === 'open' && i.body.includes(marker)).map(view) })
  }
  const m = /^\/rest\/api\/2\/issue\/([A-Z0-9_]+-\d+)(\/comment)?$/.exec(u.pathname)
  const issue = m ? s.jira.get(m[1]!) : undefined
  if (!issue) return json(404, {})
  if (m![2] && method === 'POST') {
    issue.comments.push(String(body?.body))
    return json(201, {})
  }
  if (method === 'GET') return json(200, view(issue))
  return json(405, {})
}
