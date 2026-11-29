// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H10 (0.10, chantier B, contrat 51) : client de registre d'images, en lecture
// seule, dans le service sans privilège. Trois implémentations :
// - OCI générique (API distribution v2 : /v2/_catalog, /v2/<dépôt>/tags/list) ;
// - Harbor (API v2.0 pour lister projets et dépôts, puis OCI pour les étiquettes) ;
// - Forgejo (paquets de conteneurs de l'utilisateur et de ses organisations, puis OCI).
// HTTPS seulement, résolution contrôlée (aucune adresse de bouclage), réponses
// bornées, redirections suivies seulement vers la même origine (API) ; le jeton
// n'apparaît dans aucune erreur. Une image est toujours désignée PAR EMPREINTE.

import { isIP } from 'node:net'
import { checkDigest, checkTag, drain, readAll, RegistryClient as OciHttp, RegistryError } from '../deploy/registry'
import { ForgeError, forbiddenResolvedAddress, forgeGetJson } from '../forges/http'

export { RegistryError }
export const REGISTRY_KINDS = ['harbor', 'oci', 'forgejo'] as const
export type RegistryKind = (typeof REGISTRY_KINDS)[number]

/** Bornes d'une découverte (principe 8 : aucune à régler). */
export const MAX_REPOSITORIES = 2000
export const MAX_TAGS = 500
const PAGE = 100
const MAX_PAGES = 100
const MAX_LIST_BYTES = 4 * 1024 * 1024
const REPO_RE = /^[a-z0-9]+([._-][a-z0-9]+)*(\/[a-z0-9]+([._-][a-z0-9]+)*){0,9}$/
const TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/

/** Contrat 51. */
export interface RegistryClient {
  readonly kind: RegistryKind
  listRepositories(): Promise<string[]>
  listTags(repository: string): Promise<string[]>
  resolveDigest(repository: string, tag: string): Promise<string>
  /** Accès OCI de bas niveau (manifestes, blobs) pour lire une image par empreinte. */
  readonly oci: OciHttp
}

export interface RegistryAccess {
  kind: RegistryKind
  /** https://hôte[:port] ; un chemin est refusé (l'API v2 est à la racine). */
  baseUrl: string
  username: string | null
  token: string | null
}

/** Hôte d'une adresse de registre ; HTTPS seulement, sans identifiants ni chemin. */
export function registryHost(baseUrl: string): string {
  let u: URL
  try {
    u = new URL(baseUrl)
  }
  catch {
    throw new RegistryError('E_REGISTRY_REF')
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) {
    throw new RegistryError('E_REGISTRY_REF')
  }
  const name = u.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '')
  if (!name || /^(localhost|.+\.localhost)$/i.test(name) || (isIP(name) && forbiddenResolvedAddress(name))) {
    throw new RegistryError('E_REGISTRY_REF')
  }
  return u.host
}

export function registryClient(access: RegistryAccess): RegistryClient {
  const host = registryHost(access.baseUrl)
  const oci = new OciHttp(host, { username: access.username, password: access.token })
  switch (access.kind) {
    case 'oci': return new OciRegistry(oci)
    case 'harbor': return new HarborRegistry(oci, host, access)
    case 'forgejo': return new ForgejoRegistry(oci, host, access)
  }
}

function validRepo(r: unknown): r is string {
  return typeof r === 'string' && r.length <= 256 && REPO_RE.test(r)
}

function validTag(t: unknown): t is string {
  return typeof t === 'string' && TAG_RE.test(t)
}

/** Lien « next » d'une réponse paginée de l'API v2 : même origine, sous /v2/ seulement. */
export function nextLink(header: string | string[] | undefined, base: string): string | null {
  const h = Array.isArray(header) ? header[0] : header
  if (!h || h.length > 2048) return null
  const m = /^<([^>]{1,2000})>\s*;\s*rel="?next"?/.exec(h.trim())
  if (!m) return null
  let u: URL
  try {
    u = new URL(m[1]!, base)
  }
  catch {
    return null
  }
  if (u.origin !== new URL(base).origin || !u.pathname.startsWith('/v2/')) return null
  return u.pathname + u.search
}

class OciRegistry implements RegistryClient {
  readonly kind: RegistryKind = 'oci'
  constructor(readonly oci: OciHttp) {}

  async listRepositories(): Promise<string[]> {
    const out = new Set<string>()
    let path: string | null = `/v2/_catalog?n=${PAGE}`
    for (let page = 0; path && page < MAX_PAGES && out.size < MAX_REPOSITORIES; page++) {
      const res = await this.oci.getScoped('registry:catalog:*', path)
      if (res.status !== 200) {
        drain(res)
        throw new RegistryError(res.status === 404 ? 'E_REGISTRY_NOT_FOUND' : 'E_REGISTRY_RESPONSE', res.status)
      }
      const data = parseJson(await readAll(res.body, MAX_LIST_BYTES)) as { repositories?: unknown }
      if (!Array.isArray(data.repositories)) throw new RegistryError('E_REGISTRY_RESPONSE')
      for (const r of data.repositories) if (validRepo(r) && out.size < MAX_REPOSITORIES) out.add(r)
      path = nextLink(res.headers.link, this.oci.base)
    }
    return [...out].sort((a, b) => a.localeCompare(b))
  }

  async listTags(repository: string): Promise<string[]> {
    return ociTags(this.oci, repository)
  }

  async resolveDigest(repository: string, tag: string): Promise<string> {
    if (!validRepo(repository)) throw new RegistryError('E_REGISTRY_REF')
    return checkDigest(await this.oci.resolve(repository, checkTag(tag)))
  }
}

async function ociTags(oci: OciHttp, repository: string): Promise<string[]> {
  if (!validRepo(repository)) throw new RegistryError('E_REGISTRY_REF')
  const out = new Set<string>()
  let path: string | null = `/tags/list?n=${PAGE}`
  for (let page = 0; path && page < MAX_PAGES && out.size < MAX_TAGS; page++) {
    const res = await oci.request(repository, path, { method: 'GET', headers: { accept: 'application/json' } })
    if (res.status === 404) {
      drain(res)
      return []
    }
    if (res.status !== 200) {
      drain(res)
      throw new RegistryError('E_REGISTRY_RESPONSE', res.status)
    }
    const data = parseJson(await readAll(res.body, MAX_LIST_BYTES)) as { tags?: unknown }
    if (data.tags !== null && data.tags !== undefined && !Array.isArray(data.tags)) throw new RegistryError('E_REGISTRY_RESPONSE')
    for (const t of (data.tags as unknown[] | null) ?? []) if (validTag(t) && out.size < MAX_TAGS) out.add(t)
    const next = nextLink(res.headers.link, oci.base)
    const prefix = `/v2/${repository}`
    path = next && next.startsWith(`${prefix}/tags/list`) ? next.slice(prefix.length) : null
  }
  return [...out].sort((a, b) => a.localeCompare(b))
}

function parseJson(buf: Buffer): Record<string, unknown> {
  try {
    const v = JSON.parse(buf.toString('utf8')) as unknown
    if (v && typeof v === 'object' && !Array.isArray(v)) return v as Record<string, unknown>
  }
  catch { /* réponse invalide */ }
  throw new RegistryError('E_REGISTRY_RESPONSE')
}

/** Erreur d'API (Harbor, Forgejo) ramenée aux codes du registre, sans texte libre. */
function fromForge(e: unknown): RegistryError {
  if (e instanceof RegistryError) return e
  if (e instanceof ForgeError) {
    const map: Record<string, RegistryError['code']> = {
      E_FORGE_AUTH: 'E_REGISTRY_AUTH', E_FORGE_NOT_FOUND: 'E_REGISTRY_NOT_FOUND', E_FORGE_TOO_LARGE: 'E_REGISTRY_TOO_LARGE',
      E_FORGE_TIMEOUT: 'E_REGISTRY_TIMEOUT', E_FORGE_URL: 'E_REGISTRY_REF', E_FORGE_REDIRECT: 'E_REGISTRY_RESPONSE',
      E_FORGE_RESPONSE: 'E_REGISTRY_RESPONSE', E_FORGE_RATE_LIMITED: 'E_REGISTRY_DENIED',
    }
    return new RegistryError(map[e.code] ?? 'E_REGISTRY_UNREACHABLE', e.status)
  }
  return new RegistryError('E_REGISTRY_UNREACHABLE')
}

interface ApiAuth { authScheme: 'token' | 'Bearer', token: string | null, headers?: Record<string, string> }

abstract class ApiRegistry implements RegistryClient {
  abstract readonly kind: RegistryKind
  constructor(readonly oci: OciHttp, protected readonly host: string, protected readonly access: RegistryAccess) {}
  abstract listRepositories(): Promise<string[]>

  protected abstract auth(): ApiAuth

  protected async getJson<T>(path: string): Promise<{ data: T, headers: Headers }> {
    try {
      return await forgeGetJson<T>(`https://${this.host}${path}`, { ...this.auth(), maxBytes: MAX_LIST_BYTES })
    }
    catch (e) {
      throw fromForge(e)
    }
  }

  async listTags(repository: string): Promise<string[]> {
    return ociTags(this.oci, repository)
  }

  async resolveDigest(repository: string, tag: string): Promise<string> {
    if (!validRepo(repository)) throw new RegistryError('E_REGISTRY_REF')
    return checkDigest(await this.oci.resolve(repository, checkTag(tag)))
  }
}

class HarborRegistry extends ApiRegistry {
  readonly kind: RegistryKind = 'harbor'

  protected auth(): ApiAuth {
    // Harbor : compte robot (nom « robot$… ») et son secret, en Basic.
    const basic = this.access.token
      ? `Basic ${Buffer.from(`${this.access.username ?? ''}:${this.access.token}`).toString('base64')}`
      : null
    return { authScheme: 'Bearer', token: null, headers: basic ? { authorization: basic } : {} }
  }

  async listRepositories(): Promise<string[]> {
    const out = new Set<string>()
    const projects: string[] = []
    for (let page = 1; page <= MAX_PAGES; page++) {
      const { data } = await this.getJson<unknown>(`/api/v2.0/projects?page=${page}&page_size=${PAGE}`)
      if (!Array.isArray(data)) throw new RegistryError('E_REGISTRY_RESPONSE')
      for (const p of data) {
        const name = (p as { name?: unknown })?.name
        if (typeof name === 'string' && /^[a-z0-9][a-z0-9._-]{0,254}$/.test(name)) projects.push(name)
      }
      if (data.length < PAGE) break
    }
    for (const project of projects.sort((a, b) => a.localeCompare(b))) {
      for (let page = 1; page <= MAX_PAGES && out.size < MAX_REPOSITORIES; page++) {
        const { data } = await this.getJson<unknown>(
          `/api/v2.0/projects/${encodeURIComponent(project)}/repositories?page=${page}&page_size=${PAGE}`)
        if (!Array.isArray(data)) throw new RegistryError('E_REGISTRY_RESPONSE')
        for (const r of data) {
          const name = (r as { name?: unknown })?.name
          // Harbor nomme le dépôt « projet/dépôt ».
          if (validRepo(name) && name.startsWith(`${project}/`) && out.size < MAX_REPOSITORIES) out.add(name)
        }
        if (data.length < PAGE) break
      }
    }
    return [...out].sort((a, b) => a.localeCompare(b))
  }
}

class ForgejoRegistry extends ApiRegistry {
  readonly kind: RegistryKind = 'forgejo'

  protected auth(): ApiAuth {
    return { authScheme: 'token', token: this.access.token }
  }

  async listRepositories(): Promise<string[]> {
    const owners = new Set<string>()
    const me = (await this.getJson<{ login?: unknown }>('/api/v1/user')).data
    if (typeof me?.login === 'string') owners.add(me.login)
    for (let page = 1; page <= MAX_PAGES; page++) {
      const { data } = await this.getJson<unknown>(`/api/v1/user/orgs?page=${page}&limit=50`)
      if (!Array.isArray(data)) throw new RegistryError('E_REGISTRY_RESPONSE')
      for (const o of data) {
        const name = (o as { username?: unknown, name?: unknown })?.username ?? (o as { name?: unknown })?.name
        if (typeof name === 'string') owners.add(name)
      }
      if (data.length < 50) break
    }
    const out = new Set<string>()
    for (const owner of [...owners].filter(o => /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(o)).sort((a, b) => a.localeCompare(b))) {
      for (let page = 1; page <= MAX_PAGES && out.size < MAX_REPOSITORIES; page++) {
        const { data } = await this.getJson<unknown>(
          `/api/v1/packages/${encodeURIComponent(owner)}?type=container&page=${page}&limit=50`)
        if (!Array.isArray(data)) throw new RegistryError('E_REGISTRY_RESPONSE')
        for (const p of data) {
          // Une entrée par version (étiquette) ; le dépôt OCI est « propriétaire/nom », en minuscules.
          const name = (p as { name?: unknown })?.name
          const repo = typeof name === 'string' ? `${owner.toLowerCase()}/${name.toLowerCase()}` : null
          if (validRepo(repo) && out.size < MAX_REPOSITORIES) out.add(repo)
        }
        if (data.length < 50) break
      }
    }
    return [...out].sort((a, b) => a.localeCompare(b))
  }
}

/** Filtres include/exclude : motifs « * » (un segment) et « ** » (tout), sur « dépôt » ou « dépôt:étiquette ». */
export function matchesFilters(repository: string, tag: string | null, include: string[], exclude: string[]): boolean {
  const subjects = tag ? [repository, `${repository}:${tag}`] : [repository]
  const hit = (patterns: string[]) => patterns.some(p => subjects.some(s => globToRegExp(p).test(s)))
  if (include.length && !hit(include)) return false
  return !hit(exclude)
}

export function globToRegExp(pattern: string): RegExp {
  let re = ''
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]!
    if (c === '*') {
      if (pattern[i + 1] === '*') {
        re += '.*'
        i++
      }
      else re += '[^/:]*'
    }
    else if (c === '?') re += '[^/:]'
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&')
  }
  return new RegExp(`^${re}$`)
}
