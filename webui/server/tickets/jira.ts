// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 44 (0.9, chantier B) : client Jira (API REST v2, jeton porteur :
// jeton d'accès personnel de Jira Data Center ou Server). Même transport que
// les forges (forges/http.ts) : HTTPS seulement, aucun hôte de bouclage,
// délai, réponse bornée, redirection suivie seulement vers le même hôte en
// lecture et jamais en écriture, JSON invalide refusé. Le jeton ne figure
// dans aucune erreur.
// - Description et commentaires en balisage wiki neutralisé (jira-markup.ts) ;
// - clés de ticket et de projet contrôlées, liens reconstruits (/browse/<clé>) ;
// - recherche JQL construite seulement à partir d'une clé de projet et d'un
//   repère alphanumérique contrôlés : aucune injection possible ;
// - jamais de transition : un ticket n'est fermé que par une personne.

import { ForgeError, forgeGetJson, forgeSendJson, normalizeBaseUrl, withForgeRetry, type ForgeRequest } from '../forges/http'
import { jiraFromMarkdown, MAX_JIRA_TEXT } from './jira-markup'
import { MARKER_RE, MAX_SEARCH, readTickets, ticketTitle, type RemoteTicket, type TicketClient } from './client'

export const JIRA_PROJECT_RE = /^[A-Z][A-Z0-9_]{0,29}$/
export const JIRA_KEY_RE = /^[A-Z][A-Z0-9_]{0,29}-[1-9]\d{0,9}$/
const ISSUE_TYPE_RE = /^[\p{L}\p{N} _-]{1,60}$/u
/** Réponse de Jira au plus (une recherche de 10 tickets sans champs lourds). */
export const MAX_JIRA_RESPONSE = 1024 * 1024

export interface JiraAccess {
  base_url: string
  token: string
  /** Clé du projet Jira (projects.ticket_project_key). */
  project: string
  /** Type de ticket créé (« Task » par défaut : présent dans tous les schémas). */
  issueType?: string | null
  consoleUrl: string | null
}

export interface JiraPermissions {
  create: boolean
  comment: boolean
  edit: boolean
}

function checkProject(key: string): string {
  if (!JIRA_PROJECT_RE.test(key)) throw new ForgeError('E_FORGE_INPUT')
  return key
}

function checkKey(key: string): string {
  if (!JIRA_KEY_RE.test(key)) throw new ForgeError('E_FORGE_INPUT')
  return key
}

interface IssueJson {
  key?: unknown
  fields?: { summary?: unknown, status?: { statusCategory?: { key?: unknown } } }
}

export function jiraClient(access: JiraAccess): TicketClient & { permissions: () => Promise<JiraPermissions> } {
  const base = normalizeBaseUrl(access.base_url)
  const api = `${base}/rest/api/2`
  const req: ForgeRequest = { token: access.token, authScheme: 'Bearer', maxBytes: MAX_JIRA_RESPONSE }
  const project = checkProject(access.project)
  const issueType = access.issueType && ISSUE_TYPE_RE.test(access.issueType) ? access.issueType : 'Task'
  const markup = (md: string) => jiraFromMarkdown(md, { consoleUrl: access.consoleUrl, maxLength: MAX_JIRA_TEXT })
  const toTicket = (d: IssueJson | null, fallbackTitle = '-'): RemoteTicket => {
    if (typeof d?.key !== 'string') throw new ForgeError('E_FORGE_RESPONSE')
    const key = checkKey(d.key)
    // Un ticket d'un autre projet n'est jamais pris pour l'un des nôtres.
    if (!key.startsWith(`${project}-`)) throw new ForgeError('E_FORGE_RESPONSE')
    const summary = d?.fields?.summary
    return {
      externalId: key,
      url: `${base}/browse/${key}`,
      state: d?.fields?.status?.statusCategory?.key === 'done' ? 'closed' : 'open',
      title: typeof summary === 'string' ? ticketTitle(summary) : fallbackTitle,
    }
  }
  return {
    kind: 'jira',
    async create(content) {
      const title = ticketTitle(content.title)
      const { data } = await forgeSendJson<IssueJson>(`${api}/issue`, req, {
        method: 'POST',
        json: { fields: { project: { key: project }, issuetype: { name: issueType }, summary: title, description: markup(content.body) } },
      })
      // La création ne rend que la clé : le ticket est ouvert.
      return toTicket({ key: data?.key, fields: { summary: title } }, title)
    },
    async update(id, content) {
      await withForgeRetry(() => forgeSendJson(`${api}/issue/${encodeURIComponent(checkKey(id))}`, req, {
        method: 'PUT', json: { fields: { summary: ticketTitle(content.title), description: markup(content.body) } },
      }))
    },
    async get(id) {
      try {
        const { data } = await withForgeRetry(() => forgeGetJson<IssueJson>(`${api}/issue/${encodeURIComponent(checkKey(id))}?fields=summary,status`, req))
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
      const { data } = await withForgeRetry(() => forgeSendJson<{ issues?: IssueJson[] }>(`${api}/search`, req, {
        method: 'POST',
        json: { jql: `project = "${project}" AND statusCategory != Done AND text ~ "${marker}" ORDER BY created DESC`, maxResults: limit, fields: ['summary', 'status'] },
      }))
      return readTickets<IssueJson>(data?.issues, limit, i => toTicket(i))
    },
    async comment(id, body) {
      // Jamais rejoué : un commentaire n'est pas idempotent.
      await forgeSendJson(`${api}/issue/${encodeURIComponent(checkKey(id))}/comment`, req, { method: 'POST', json: { body: markup(body) } })
    },
    /** Droits du jeton sur le projet (aucune écriture sans eux). */
    async permissions() {
      const { data } = await withForgeRetry(() => forgeGetJson<{ permissions?: Record<string, { havePermission?: unknown }> }>(
        `${api}/mypermissions?projectKey=${encodeURIComponent(project)}&permissions=CREATE_ISSUES,ADD_COMMENTS,EDIT_ISSUES`, req))
      const has = (k: string) => data?.permissions?.[k]?.havePermission === true
      return { create: has('CREATE_ISSUES'), comment: has('ADD_COMMENTS'), edit: has('EDIT_ISSUES') }
    },
  }
}
