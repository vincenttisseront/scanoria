// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Test de connexion d'un dépôt Git en HTTPS (assistant d'ajout, 1.1) : une
// seule requête « smart HTTP » (GET <dépôt>/info/refs?service=git-upload-pack),
// avec le jeton s'il est fourni, par le transport des forges (HTTPS seulement,
// aucun bouclage ni lien local, délai et taille bornés, redirections sur le
// même hôte). Rien n'est cloné ni exécuté ; seule la liste des branches et la
// branche par défaut sont lues. Le jeton ne figure jamais dans une erreur.

import { ForgeError, forgeGet } from '../forges/http'

const MAX_BRANCHES = 200
const SHA_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/

export interface GitProbe {
  default_branch: string | null
  branches: string[]
}

/** Lignes « pkt-line » d'une annonce de références (protocole 0 ou 1). */
export function parsePktLines(body: Buffer): string[] {
  const out: string[] = []
  let i = 0
  while (i + 4 <= body.length) {
    const len = Number.parseInt(body.subarray(i, i + 4).toString('ascii'), 16)
    if (!Number.isInteger(len) || len < 0) throw new ForgeError('E_FORGE_RESPONSE')
    if (len === 0) {
      i += 4
      continue
    }
    if (len < 4 || i + len > body.length) throw new ForgeError('E_FORGE_RESPONSE')
    out.push(body.subarray(i + 4, i + len).toString('utf8').replace(/\n$/, ''))
    i += len
  }
  return out
}

/** Branches et branche par défaut (symref HEAD) d'une annonce de références. */
export function parseAdvertisement(body: Buffer): GitProbe {
  const lines = parsePktLines(body)
  if (!lines.length || lines[0] !== '# service=git-upload-pack') throw new ForgeError('E_FORGE_RESPONSE')
  let defaultBranch: string | null = null
  const branches: string[] = []
  for (const line of lines.slice(1)) {
    const [ref, caps] = line.split('\0')
    const [sha, name] = (ref ?? '').split(' ')
    if (!sha || !name || !SHA_RE.test(sha)) continue
    const head = /(?:^| )symref=HEAD:refs\/heads\/(\S+)/.exec(caps ?? '')
    if (head) defaultBranch = head[1]!
    if (name.startsWith('refs/heads/') && branches.length < MAX_BRANCHES) branches.push(name.slice('refs/heads/'.length))
  }
  if (defaultBranch && !branches.includes(defaultBranch)) defaultBranch = null
  return { default_branch: defaultBranch ?? (branches.includes('main') ? 'main' : branches.includes('master') ? 'master' : branches[0] ?? null), branches }
}

/** Interroge le dépôt (URL déjà validée par parseGitUrl, en HTTPS). */
export async function probeHttpsRepo(url: string, auth: { token?: string, username?: string } = {}): Promise<GitProbe> {
  const headers: Record<string, string> = {}
  if (auth.token) headers.authorization = `Basic ${Buffer.from(`${auth.username || 'oauth2'}:${auth.token}`).toString('base64')}`
  const res = await forgeGet(`${url.replace(/\/+$/, '')}/info/refs?service=git-upload-pack`, {
    authScheme: 'token',
    accept: '*/*',
    headers,
    timeoutMs: 15_000,
    maxBytes: 4 * 1024 * 1024,
  })
  const type = res.headers.get('content-type') ?? ''
  // Page de connexion HTML ou serveur « dumb HTTP » : pas un dépôt joignable ainsi.
  if (!type.startsWith('application/x-git-upload-pack-advertisement')) throw new ForgeError('E_FORGE_RESPONSE', res.status)
  return parseAdvertisement(res.body)
}
