// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 45 (0.9, chantier C) : écritures de remédiation dans une forge,
// au-dessus du client du contrat 30 et des écritures de déploiement (contrat
// 42) : lecture d'un fichier, branche + commit, PR BROUILLON étiquetée, et
// lecture de l'état d'une PR (ouverte, fusionnée, fermée).
// Ce module n'expose AUCUNE fusion ni fusion automatique : l'objet rendu ne
// porte que les fonctions ci-dessous (I4 : « jamais fusionnée par
// l'appliance »). Les textes publiés passent par sanitizeForForge.
//
// Brouillon :
// - GitHub : « draft: true » ;
// - Forgejo : titre préfixé « WIP: » (brouillon natif de Forgejo) ;
// - GitLab : titre préfixé « Draft: » (brouillon natif de GitLab).

import { ForgeError, forgeGetJson, forgeSendJson, normalizeBaseUrl, withForgeRetry, type ForgeRequest } from './http'
import { checkFullName, checkRef, encodePath, type ForgeAccess } from './types'
import { checkNumber } from './pr-types'
import { githubApiBase } from './github'
import { gitlabApiBase, gitlabProjectId, gitlabRequest } from './gitlab'
import { inertPlainText, sanitizeForForge } from './sanitize'
import { statusDescription } from './client'
import { forgeDeployer, type FileChange, type OpenedPullRequest, type RepoFile } from './deploy'

/** Étiquette de toute PR de correctif IA (I4). */
export const AI_LABEL = 'proposé par IA'
const AI_LABEL_COLOR = '#7c3aed'

export type PullRequestState = 'open' | 'merged' | 'closed'

export interface DraftPullRequest {
  head: string
  base: string
  title: string
  body: string
  labels: string[]
}

export interface RemediationWriter {
  kind: ForgeAccess['kind']
  readFile: (repo: string, ref: string, path: string, maxBytes: number) => Promise<RepoFile | null>
  branchHead: (repo: string, branch: string) => Promise<string>
  commitFiles: (repo: string, base: string, branch: string, message: string, files: FileChange[]) => Promise<string>
  /** PR brouillon, étiquetée ; jamais fusionnée. */
  openDraftPullRequest: (repo: string, pr: DraftPullRequest) => Promise<OpenedPullRequest>
  pullRequestState: (repo: string, number: number) => Promise<PullRequestState>
}

const httpsUrl = (v: unknown): string | null => (typeof v === 'string' && v.startsWith('https://') && v.length <= 500 ? v : null)
const LABEL_RE = /^[\p{L}\p{N} ._:/-]{1,50}$/u

function checkLabels(labels: string[]): string[] {
  const out = [...new Set(labels)].slice(0, 5)
  if (out.some(l => !LABEL_RE.test(l))) throw new ForgeError('E_FORGE_INPUT')
  return out
}

function draftTitle(prefix: string, title: string): string {
  const t = statusDescription(inertPlainText(title))
  return statusDescription(t.startsWith(prefix) ? t : `${prefix}${t}`)
}

interface Impl {
  openDraftPullRequest: RemediationWriter['openDraftPullRequest']
  pullRequestState: RemediationWriter['pullRequestState']
}

function forgejoImpl(access: ForgeAccess): Impl {
  const api = `${access.base_url}/api/v1`
  const req: ForgeRequest = { token: access.token, authScheme: 'token' }
  const repoUrl = (r: string) => `${api}/repos/${encodePath(checkFullName(r))}`
  async function labelIds(repo: string, names: string[]): Promise<number[]> {
    const { data } = await forgeGetJson<{ id?: unknown, name?: unknown }[]>(`${repoUrl(repo)}/labels?limit=50`, req)
    const known = new Map((Array.isArray(data) ? data : []).filter(l => typeof l?.id === 'number' && typeof l?.name === 'string').map(l => [l.name as string, l.id as number]))
    const ids: number[] = []
    for (const n of names) {
      let id = known.get(n)
      if (id === undefined) {
        const { data: created } = await forgeSendJson<{ id?: unknown }>(`${repoUrl(repo)}/labels`, req, { method: 'POST', json: { name: n, color: AI_LABEL_COLOR } })
        id = checkNumber(created?.id)
      }
      ids.push(id)
    }
    return ids
  }
  return {
    async openDraftPullRequest(repo, pr) {
      const { data } = await forgeSendJson<{ number?: unknown, html_url?: unknown }>(`${repoUrl(repo)}/pulls`, req, {
        method: 'POST', json: { head: checkRef(pr.head), base: checkRef(pr.base), title: draftTitle('WIP: ', pr.title), body: pr.body },
      })
      const number = checkNumber(data?.number)
      // La PR existe : un échec d'étiquetage ne doit pas la perdre (titre et description la marquent déjà « proposé par IA »).
      if (pr.labels.length) {
        await labelIds(repo, pr.labels)
          .then(ids => forgeSendJson(`${repoUrl(repo)}/issues/${number}/labels`, req, { method: 'POST', json: { labels: ids } }))
          .catch(() => undefined)
      }
      return { number, url: httpsUrl(data?.html_url) }
    },
    async pullRequestState(repo, number) {
      const { data } = await forgeGetJson<{ state?: unknown, merged?: unknown }>(`${repoUrl(repo)}/pulls/${checkNumber(number)}`, req)
      return data?.merged === true ? 'merged' : data?.state === 'open' ? 'open' : 'closed'
    },
  }
}

function githubImpl(access: ForgeAccess): Impl {
  const api = githubApiBase(access.base_url)
  const req: ForgeRequest = { token: access.token, authScheme: 'Bearer', accept: 'application/vnd.github+json', headers: { 'x-github-api-version': '2022-11-28' } }
  const repoUrl = (r: string) => `${api}/repos/${encodePath(checkFullName(r))}`
  return {
    async openDraftPullRequest(repo, pr) {
      const { data } = await forgeSendJson<{ number?: unknown, html_url?: unknown }>(`${repoUrl(repo)}/pulls`, req, {
        method: 'POST', json: { head: checkRef(pr.head), base: checkRef(pr.base), title: statusDescription(inertPlainText(pr.title)), body: pr.body, draft: true, maintainer_can_modify: false },
      })
      const number = checkNumber(data?.number)
      if (pr.labels.length) await forgeSendJson(`${repoUrl(repo)}/issues/${number}/labels`, req, { method: 'POST', json: { labels: pr.labels } }).catch(() => undefined)
      return { number, url: httpsUrl(data?.html_url) }
    },
    async pullRequestState(repo, number) {
      const { data } = await forgeGetJson<{ state?: unknown, merged_at?: unknown }>(`${repoUrl(repo)}/pulls/${checkNumber(number)}`, req)
      return typeof data?.merged_at === 'string' ? 'merged' : data?.state === 'open' ? 'open' : 'closed'
    },
  }
}

function gitlabImpl(access: ForgeAccess): Impl {
  const api = gitlabApiBase(access.base_url)
  const req = gitlabRequest(access)
  const proj = (r: string) => `${api}/projects/${gitlabProjectId(r)}`
  return {
    async openDraftPullRequest(repo, pr) {
      const { data } = await forgeSendJson<{ iid?: unknown, web_url?: unknown }>(`${proj(repo)}/merge_requests`, req, {
        method: 'POST',
        json: { source_branch: checkRef(pr.head), target_branch: checkRef(pr.base), title: draftTitle('Draft: ', pr.title), description: pr.body,
          ...(pr.labels.length ? { labels: pr.labels.join(',') } : {}), remove_source_branch: true },
      })
      return { number: checkNumber(data?.iid), url: httpsUrl(data?.web_url) }
    },
    async pullRequestState(repo, number) {
      const { data } = await forgeGetJson<{ state?: unknown }>(`${proj(repo)}/merge_requests/${checkNumber(number)}`, req)
      return data?.state === 'merged' ? 'merged' : data?.state === 'opened' ? 'open' : 'closed'
    },
  }
}

export function remediationWriter(access: ForgeAccess, opts: { consoleUrl: string | null }): RemediationWriter {
  const a = { ...access, base_url: normalizeBaseUrl(access.base_url) }
  const impl = a.kind === 'forgejo' ? forgejoImpl(a) : a.kind === 'github' ? githubImpl(a) : a.kind === 'gitlab' ? gitlabImpl(a) : null
  if (!impl) throw new ForgeError('E_FORGE_UNSUPPORTED')
  const deployer = forgeDeployer(a, opts)
  const clean = (md: string) => sanitizeForForge(md, { consoleUrl: opts.consoleUrl })
  // Seules ces fonctions sont exposées : ni fusion ni fusion automatique.
  return {
    kind: a.kind,
    readFile: (repo, ref, path, maxBytes) => deployer.readFile(repo, ref, path, maxBytes),
    branchHead: (repo, branch) => deployer.branchHead(repo, branch),
    commitFiles: (repo, base, branch, message, files) => deployer.commitFiles(repo, base, branch, message, files),
    // Une ouverture n'est jamais rejouée automatiquement (pas de PR en double).
    openDraftPullRequest: async (repo, pr) => impl.openDraftPullRequest(repo, { ...pr, body: clean(pr.body), labels: checkLabels(pr.labels) }),
    pullRequestState: (repo, number) => withForgeRetry(() => impl.pullRequestState(repo, number)),
  }
}
