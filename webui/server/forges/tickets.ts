// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 44 (0.9, chantier B) : tickets d'une forge (H9), en ajout au client
// du contrat 30. Forgejo (API v1), GitHub (REST v3) et GitLab (API v4) :
// création, mise à jour du titre et de la description, lecture, recherche
// d'un repère exact, commentaire. Jamais de fermeture ni de changement
// d'état : un ticket n'est fermé que par une personne.
// - Tout texte publié passe par sanitizeForForge (titre : une ligne neutre) ;
// - liens reconstruits depuis l'adresse de la forge, jamais repris d'une
//   réponse sans contrôle d'origine ;
// - délais, tailles et redirections de http.ts, réessais sur erreur passagère
//   pour les lectures et les mises à jour (une création n'est jamais rejouée :
//   deux tickets seraient pires qu'un échec visible, rattrapé par le repère).

import { ForgeError, forgeGetJson, forgeSendJson, normalizeBaseUrl, withForgeRetry, type ForgeRequest } from './http'
import { checkFullName, encodePath, type ForgeAccess } from './types'
import { checkNumber } from './pr-types'
import { githubApiBase } from './github'
import { gitlabApiBase, gitlabProjectId, gitlabRequest } from './gitlab'
import { sanitizeForForge } from './sanitize'
import { MARKER_RE, MAX_ASSIGNEES, MAX_BODY, MAX_SEARCH, readTickets, ticketTitle, type RemoteTicket, type TicketClient } from '../tickets/client'

const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,38}[A-Za-z0-9])?$/

export interface ForgeTicketOptions {
  consoleUrl: string | null
}

/** Comptes affectables : identifiants simples, sans équipe ni adresse, sans doublon, bornés. */
export function assignableLogins(owners: readonly string[]): string[] {
  const out: string[] = []
  for (const o of owners) {
    const login = o.trim().replace(/^@/, '')
    if (LOGIN_RE.test(login) && !out.some(x => x.toLowerCase() === login.toLowerCase())) out.push(login)
    if (out.length >= MAX_ASSIGNEES) break
  }
  return out
}

function issueNumber(id: string): number {
  if (!/^[1-9]\d{0,9}$/.test(id)) throw new ForgeError('E_FORGE_INPUT')
  return checkNumber(Number(id))
}

function sameOrigin(url: unknown, base: string, path: string): string {
  const fallback = `${base}/${path}`
  if (typeof url !== 'string' || url.length > 500) return fallback
  try {
    const u = new URL(url)
    const b = new URL(base)
    return u.protocol === 'https:' && !u.username && !u.password && u.host === b.host ? u.toString() : fallback
  }
  catch {
    return fallback
  }
}

/** Affectation refusée (compte inconnu, sans accès) : la création est retentée sans. */
function assigneeRefused(err: unknown): boolean {
  return err instanceof ForgeError && err.code === 'E_FORGE_RESPONSE' && (err.status === 422 || err.status === 400)
}

interface IssueJson { number?: unknown, iid?: unknown, html_url?: unknown, web_url?: unknown, state?: unknown, title?: unknown, pull_request?: unknown }

function forgejoLike(kind: 'forgejo' | 'github', access: ForgeAccess, repo: string): TicketClient {
  const base = access.base_url
  const api = kind === 'github' ? githubApiBase(base) : `${base}/api/v1`
  const req: ForgeRequest = kind === 'github'
    ? { token: access.token, authScheme: 'Bearer', accept: 'application/vnd.github+json', headers: { 'x-github-api-version': '2022-11-28' }, maxBytes: 2 * 1024 * 1024 }
    : { token: access.token, authScheme: 'token', maxBytes: 2 * 1024 * 1024 }
  const full = checkFullName(repo)
  const repoUrl = `${api}/repos/${encodePath(full)}`
  const toTicket = (d: IssueJson | null): RemoteTicket => {
    const n = checkNumber(d?.number)
    return {
      externalId: String(n),
      url: sameOrigin(d?.html_url, base, `${full}/issues/${n}`),
      state: d?.state === 'closed' ? 'closed' : 'open',
      title: typeof d?.title === 'string' ? ticketTitle(d.title) : '-',
    }
  }
  return {
    kind,
    async create(content) {
      const json = { title: ticketTitle(content.title), body: content.body }
      const assignees = assignableLogins(content.assignees ?? [])
      try {
        const { data } = await forgeSendJson<IssueJson>(`${repoUrl}/issues`, req, { method: 'POST', json: assignees.length ? { ...json, assignees } : json })
        return toTicket(data)
      }
      catch (err) {
        if (!assignees.length || !assigneeRefused(err)) throw err
        const { data } = await forgeSendJson<IssueJson>(`${repoUrl}/issues`, req, { method: 'POST', json })
        return toTicket(data)
      }
    },
    async update(id, content) {
      await withForgeRetry(() => forgeSendJson(`${repoUrl}/issues/${issueNumber(id)}`, req, { method: 'PATCH', json: { title: ticketTitle(content.title), body: content.body } }))
    },
    async get(id) {
      try {
        const { data } = await withForgeRetry(() => forgeGetJson<IssueJson>(`${repoUrl}/issues/${issueNumber(id)}`, req))
        // Une PR porte le même numéro qu'un ticket : jamais confondue.
        if (data?.pull_request) return null
        return toTicket(data)
      }
      catch (err) {
        if (err instanceof ForgeError && err.code === 'E_FORGE_NOT_FOUND') return null
        throw err
      }
    },
    async search(marker, max = MAX_SEARCH) {
      if (!MARKER_RE.test(marker)) throw new ForgeError('E_FORGE_INPUT')
      const limit = Math.min(Math.max(1, max), MAX_SEARCH)
      const items = kind === 'github'
        ? (await withForgeRetry(() => forgeGetJson<{ items?: IssueJson[] }>(
            `${api}/search/issues?q=${encodeURIComponent(`${marker} repo:${full} is:issue is:open in:body`)}&per_page=${limit}`, req))).data?.items
        : (await withForgeRetry(() => forgeGetJson<IssueJson[]>(
            `${repoUrl}/issues?state=open&type=issues&q=${encodeURIComponent(marker)}&limit=${limit}`, req))).data
      return readTickets<IssueJson>(items, limit, toTicket, i => !i.pull_request)
    },
    async comment(id, body) {
      // Jamais rejoué : un commentaire n'est pas idempotent.
      await forgeSendJson(`${repoUrl}/issues/${issueNumber(id)}/comments`, req, { method: 'POST', json: { body } })
    },
  }
}

function gitlabTickets(access: ForgeAccess, repo: string): TicketClient {
  const base = access.base_url
  const api = gitlabApiBase(base)
  const req: ForgeRequest = { ...gitlabRequest(access), maxBytes: 2 * 1024 * 1024 }
  const full = checkFullName(repo)
  const proj = `${api}/projects/${gitlabProjectId(full)}`
  const toTicket = (d: IssueJson | null): RemoteTicket => {
    const n = checkNumber(d?.iid)
    return {
      externalId: String(n),
      url: sameOrigin(d?.web_url, base, `${full}/-/issues/${n}`),
      state: d?.state === 'closed' ? 'closed' : 'open',
      title: typeof d?.title === 'string' ? ticketTitle(d.title) : '-',
    }
  }
  return {
    kind: 'gitlab',
    // GitLab affecte par identifiant numérique : pas d'affectation par nom de compte.
    async create(content) {
      const { data } = await forgeSendJson<IssueJson>(`${proj}/issues`, req, { method: 'POST', json: { title: ticketTitle(content.title), description: content.body } })
      return toTicket(data)
    },
    async update(id, content) {
      await withForgeRetry(() => forgeSendJson(`${proj}/issues/${issueNumber(id)}`, req, { method: 'PUT', json: { title: ticketTitle(content.title), description: content.body } }))
    },
    async get(id) {
      try {
        const { data } = await withForgeRetry(() => forgeGetJson<IssueJson>(`${proj}/issues/${issueNumber(id)}`, req))
        return toTicket(data)
      }
      catch (err) {
        if (err instanceof ForgeError && err.code === 'E_FORGE_NOT_FOUND') return null
        throw err
      }
    },
    async search(marker, max = MAX_SEARCH) {
      if (!MARKER_RE.test(marker)) throw new ForgeError('E_FORGE_INPUT')
      const limit = Math.min(Math.max(1, max), MAX_SEARCH)
      const { data } = await withForgeRetry(() => forgeGetJson<IssueJson[]>(
        `${proj}/issues?state=opened&in=description&search=${encodeURIComponent(marker)}&per_page=${limit}`, req))
      return readTickets<IssueJson>(data, limit, toTicket)
    },
    async comment(id, body) {
      // Jamais rejoué : un commentaire n'est pas idempotent.
      await forgeSendJson(`${proj}/issues/${issueNumber(id)}/notes`, req, { method: 'POST', json: { body } })
    },
  }
}

/**
 * Contrat 44 : tickets d'un dépôt de la forge. Les textes sont neutralisés
 * ici, une seule fois (sanitizeForForge n'est pas idempotent : le rendu de
 * tickets/render.ts ne l'appelle jamais), et bornés.
 */
export function forgeTicketClient(access: ForgeAccess, repo: string, opts: ForgeTicketOptions): TicketClient {
  const a = { ...access, base_url: normalizeBaseUrl(access.base_url) }
  const impl = a.kind === 'forgejo' || a.kind === 'github' ? forgejoLike(a.kind, a, repo) : a.kind === 'gitlab' ? gitlabTickets(a, repo) : null
  if (!impl) throw new ForgeError('E_FORGE_UNSUPPORTED')
  const clean = (md: string) => sanitizeForForge(md, { consoleUrl: opts.consoleUrl, maxLength: MAX_BODY })
  return {
    kind: impl.kind,
    create: content => impl.create({ ...content, body: clean(content.body) }),
    update: (id, content) => impl.update(id, { ...content, body: clean(content.body) }),
    get: id => impl.get(id),
    search: (marker, max) => impl.search(marker, max),
    comment: (id, body) => impl.comment(id, clean(body)),
  }
}
