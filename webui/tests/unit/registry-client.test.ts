// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H10 (0.10, chantier B), contrat 51 : client de registre (OCI, Harbor,
// Forgejo) contre de faux registres : pagination, filtres, adresse HTTPS
// imposée, liens « next » étrangers, redirections de blob, réponses hostiles,
// et préparation d'une image par empreinte (archive OCI vérifiée).

import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { createRegistryTransport, setRegistryTransport } from '../../server/deploy/registry'
import { setForgeTransport } from '../../server/forges/http'
import { MAX_TAGS, RegistryError, globToRegExp, matchesFilters, nextLink, registryClient, registryHost } from '../../server/registries/client'
import { SOURCE_DIGEST_ANNOTATION, appliancePlatform, stageImage, tarHeader, unstageImage } from '../../server/registries/stage'
import { fakeToken } from '../helpers/fake-forge'
import { fakeRegistry } from '../helpers/fake-registry'

const HOST = 'registre.exemple.test'
const BASE = `https://${HOST}`
const STAGE_ID = '3f2b8c1e-4d5a-4b6c-9d7e-8f9a0b1c2d3e'
const code = async (p: Promise<unknown>) => p.then(() => null, (e: unknown) => (e instanceof RegistryError ? e.code : String(e)))
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } })

/** Lit les entrées d'une archive tar ustar (nom → contenu). */
function untar(buf: Buffer): Map<string, Buffer> {
  const out = new Map<string, Buffer>()
  let off = 0
  while (off + 512 <= buf.length) {
    const h = buf.subarray(off, off + 512)
    if (h.every(b => b === 0)) break
    const name = h.subarray(0, 100).toString('utf8').replace(/\0.*$/s, '')
    const prefix = h.subarray(345, 500).toString('utf8').replace(/\0.*$/s, '')
    const size = Number.parseInt(h.subarray(124, 136).toString('ascii').replace(/\0.*$/s, '').trim(), 8)
    out.set(prefix ? `${prefix}/${name}` : name, buf.subarray(off + 512, off + 512 + size))
    off += 512 + Math.ceil(size / 512) * 512
  }
  return out
}

describe('registry-client', () => {
  afterEach(() => {
    setRegistryTransport()
    setForgeTransport()
  })

  it('adresse : HTTPS seulement, sans identifiants, chemin, requête ni fragment', () => {
    expect(registryHost(BASE)).toBe(HOST)
    expect(registryHost(`${BASE}:5000/`)).toBe(`${HOST}:5000`)
    for (const bad of [`http://${HOST}`, `${BASE}/v2`, `https://robot:x@${HOST}`, `${BASE}/?a=1`, `${BASE}/#x`, 'ftp://registre.exemple.test', 'pas une adresse']) {
      expect(() => registryHost(bad), bad).toThrow(RegistryError)
    }
    expect(() => registryClient({ kind: 'oci', baseUrl: `http://${HOST}`, username: null, token: null })).toThrow(RegistryError)
    // Bouclage, lien local et non spécifiée refusés aussi en adresse littérale ; une adresse ordinaire passe.
    for (const bad of ['https://127.0.0.1', 'https://169.254.169.254', 'https://[::1]', 'https://[::ffff:127.0.0.1]', 'https://0.0.0.0', 'https://localhost', 'https://depot.localhost:5000']) {
      expect(() => registryHost(bad), bad).toThrow(RegistryError)
    }
    expect(registryHost('https://192.0.2.10:5000')).toBe('192.0.2.10:5000')
  })

  it('transport : une adresse littérale refusée ne part jamais', async () => {
    const send = createRegistryTransport()
    for (const url of ['https://127.0.0.1:5000/v2/', 'https://[::1]/v2/', 'https://169.254.169.254/v2/']) {
      expect(await code(send(url, { method: 'GET', headers: {}, timeoutMs: 1000 })), url).toBe('E_REGISTRY_REF')
    }
  })

  it('lien « next » : même origine et sous /v2/ seulement', () => {
    expect(nextLink('</v2/_catalog?n=2&last=b>; rel="next"', BASE)).toBe('/v2/_catalog?n=2&last=b')
    expect(nextLink(`<${BASE}/v2/a/tags/list?last=x>; rel=next`, BASE)).toBe('/v2/a/tags/list?last=x')
    expect(nextLink('<https://ailleurs.exemple.test/v2/_catalog>; rel="next"', BASE)).toBeNull()
    expect(nextLink('</api/x>; rel="next"', BASE)).toBeNull()
    expect(nextLink('</v2/x>; rel="prev"', BASE)).toBeNull()
    expect(nextLink(undefined, BASE)).toBeNull()
    expect(nextLink(`<${'a'.repeat(3000)}>; rel="next"`, BASE)).toBeNull()
  })

  it('OCI : catalogue et étiquettes paginés, triés, empreinte résolue', async () => {
    const reg = fakeRegistry(HOST, { token: 'jeton-de-test' })
    reg.pageSize = 2
    setRegistryTransport(reg.transport)
    for (const r of ['equipe/e', 'equipe/a', 'equipe/c', 'equipe/b', 'equipe/d']) reg.addImage(r, 'v1')
    for (const t of ['v2', 'v3', 'latest']) reg.addImage('equipe/a', t)
    const c = registryClient({ kind: 'oci', baseUrl: BASE, username: null, token: null })
    expect(await c.listRepositories()).toEqual(['equipe/a', 'equipe/b', 'equipe/c', 'equipe/d', 'equipe/e'])
    expect(await c.listTags('equipe/a')).toEqual(['latest', 'v1', 'v2', 'v3'])
    expect(await c.listTags('equipe/absent')).toEqual([])
    const digest = await c.resolveDigest('equipe/a', 'v2')
    expect(digest).toMatch(/^sha256:[0-9a-f]{64}$/)
    // Trois pages (la première est rejouée une fois avec le jeton Bearer).
    expect(new Set(reg.log.filter(l => l.startsWith('GET /v2/_catalog'))).size).toBe(3)
    expect(await code(c.resolveDigest('equipe/a', '../x'))).toBe('E_REGISTRY_REF')
    expect(await code(c.listTags('../x'))).toBe('E_REGISTRY_REF')
  })

  it('OCI : réponses hostiles (JSON invalide, noms piégés, lien étranger, trop d\'étiquettes)', async () => {
    const reg = fakeRegistry(HOST)
    setRegistryTransport(reg.transport)
    const c = registryClient({ kind: 'oci', baseUrl: BASE, username: null, token: null })
    reg.override = u => (u.pathname === '/v2/_catalog' ? { status: 200, headers: { 'content-type': 'application/json' }, body: Readable.from([Buffer.from('<html>')]) } : null)
    expect(await code(c.listRepositories())).toBe('E_REGISTRY_RESPONSE')
    reg.override = u => (u.pathname === '/v2/_catalog'
      ? { status: 200, headers: { link: '<https://ailleurs.exemple.test/v2/_catalog?last=z>; rel="next"' }, body: Readable.from([Buffer.from(JSON.stringify({ repositories: ['ok/app', '../etc', 'A/Majuscule', 42, 'x'.repeat(300)] }))]) }
      : null)
    expect(await c.listRepositories()).toEqual(['ok/app'])
    expect(reg.log.filter(l => l.includes('ailleurs'))).toHaveLength(0)
    reg.override = u => (u.pathname === '/v2/_catalog' ? { status: 500, headers: {}, body: Readable.from([]) } : null)
    expect(await code(c.listRepositories())).toBe('E_REGISTRY_RESPONSE')
    reg.override = u => (u.pathname.endsWith('/tags/list')
      ? { status: 200, headers: {}, body: Readable.from([Buffer.from(JSON.stringify({ tags: 'pas une liste' }))]) }
      : null)
    expect(await code(c.listTags('ok/app'))).toBe('E_REGISTRY_RESPONSE')
    const many = Array.from({ length: MAX_TAGS + 50 }, (_, i) => `v${i}`)
    reg.override = u => (u.pathname.endsWith('/tags/list')
      ? { status: 200, headers: {}, body: Readable.from([Buffer.from(JSON.stringify({ tags: [...many, '-invalide', 'a b'] }))]) }
      : null)
    const tags = await c.listTags('ok/app')
    expect(tags).toHaveLength(MAX_TAGS)
    expect(tags).not.toContain('-invalide')
    reg.override = u => (u.pathname.endsWith('/tags/list') ? { status: 200, headers: {}, body: Readable.from([Buffer.from(JSON.stringify({ tags: null }))]) } : null)
    expect(await c.listTags('ok/app')).toEqual([])
  })

  it('Harbor : projets puis dépôts paginés, authentification Basic du compte robot', async () => {
    const secret = fakeToken()
    const seen: string[] = []
    setForgeTransport(async (url, init) => {
      const u = new URL(url)
      seen.push(`${u.pathname}${u.search}`)
      expect((init.headers as Record<string, string>).authorization).toBe(`Basic ${Buffer.from(`robot$scan:${secret}`).toString('base64')}`)
      if (u.pathname === '/api/v2.0/projects') return json(u.searchParams.get('page') === '1' ? [{ name: 'equipe' }, { name: 'Mauvais Nom' }] : [])
      if (u.pathname === '/api/v2.0/projects/equipe/repositories') return json([{ name: 'equipe/app' }, { name: 'autre/intrus' }, { name: 'equipe/../x' }])
      return json({}, 404)
    })
    const c = registryClient({ kind: 'harbor', baseUrl: BASE, username: 'robot$scan', token: secret })
    expect(c.kind).toBe('harbor')
    expect(await c.listRepositories()).toEqual(['equipe/app'])
    expect(seen.some(s => s.includes('Mauvais'))).toBe(false)
  })

  it('Harbor : erreurs d\'API ramenées aux codes du registre, sans texte libre', async () => {
    setForgeTransport(async () => json({ errors: [{ message: 'secret interne' }] }, 401))
    const c = registryClient({ kind: 'harbor', baseUrl: BASE, username: 'robot$scan', token: fakeToken() })
    const e = await c.listRepositories().catch((x: unknown) => x)
    expect(e).toBeInstanceOf(RegistryError)
    expect((e as RegistryError).code).toBe('E_REGISTRY_AUTH')
    expect(String((e as Error).message)).not.toContain('secret interne')
    setForgeTransport(async () => json({ pas: 'une liste' }))
    expect(await code(c.listRepositories())).toBe('E_REGISTRY_RESPONSE')
  })

  it('Forgejo : paquets container de l\'utilisateur et de ses organisations', async () => {
    const token = fakeToken()
    setForgeTransport(async (url, init) => {
      const u = new URL(url)
      expect((init.headers as Record<string, string>).authorization).toBe(`token ${token}`)
      if (u.pathname === '/api/v1/user') return json({ login: 'robot' })
      if (u.pathname === '/api/v1/user/orgs') return json([{ username: 'Equipe' }])
      if (u.pathname === '/api/v1/packages/Equipe') {
        expect(u.searchParams.get('type')).toBe('container')
        return json([{ name: 'App' }, { name: 'App' }, { name: '../piege' }])
      }
      if (u.pathname === '/api/v1/packages/robot') return json([])
      return json({}, 404)
    })
    const c = registryClient({ kind: 'forgejo', baseUrl: BASE, username: null, token })
    expect(await c.listRepositories()).toEqual(['equipe/app'])
  })

  it('filtres : « * » sur un segment, « ** » sur tout, exclusion prioritaire', () => {
    expect(matchesFilters('equipe/app', 'v1', [], [])).toBe(true)
    expect(matchesFilters('equipe/app', 'v1', ['equipe/*'], [])).toBe(true)
    expect(matchesFilters('equipe/sous/app', null, ['equipe/*'], [])).toBe(false)
    expect(matchesFilters('equipe/sous/app', null, ['equipe/**'], [])).toBe(true)
    expect(matchesFilters('equipe/app', 'dev-1', ['equipe/**'], ['*/*:dev-*'])).toBe(false)
    expect(matchesFilters('equipe/app', 'v1', [], ['autre/*'])).toBe(true)
    expect(globToRegExp('a.b?').test('a.bc')).toBe(true)
    expect(globToRegExp('a.b').test('axb')).toBe(false)
  })
})

describe('registry-stage', () => {
  let dir: string
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'registry-stage-'))
  })
  afterEach(async () => {
    setRegistryTransport()
    await rm(dir, { recursive: true, force: true })
  })

  it('archive OCI par empreinte : manifeste, configuration, couches, annotation de l\'empreinte source', async () => {
    const reg = fakeRegistry(HOST)
    setRegistryTransport(reg.transport)
    const digest = reg.addImage('equipe/app', 'v1', { 'org.opencontainers.image.source': 'https://forge.exemple.test/equipe/app' })
    const c = registryClient({ kind: 'oci', baseUrl: BASE, username: null, token: null })
    const out = await stageImage(c.oci, 'equipe/app', digest, dir, STAGE_ID)
    expect(out.manifestDigest).toBe(digest)
    const files = untar(await readFile(out.path))
    expect([...files.keys()].sort((a, b) => a.localeCompare(b))[0]).toMatch(/^blobs\/sha256\//)
    const index = JSON.parse(files.get('index.json')!.toString())
    expect(index.manifests).toHaveLength(1)
    expect(index.manifests[0].digest).toBe(digest)
    expect(index.manifests[0].annotations[SOURCE_DIGEST_ANNOTATION]).toBe(digest)
    expect(JSON.parse(files.get('oci-layout')!.toString())).toEqual({ imageLayoutVersion: '1.0.0' })
    expect([...files.keys()].filter(k => k.startsWith('blobs/'))).toHaveLength(3)
    // Lisible aussi au format « docker save » : configuration et couches désignent les mêmes blobs.
    const docker = JSON.parse(files.get('manifest.json')!.toString()) as { Config: string, Layers: string[] }[]
    expect(docker).toHaveLength(1)
    for (const p of [docker[0]!.Config, ...docker[0]!.Layers]) expect(files.has(p), p).toBe(true)
    expect(docker[0]!.Layers).toHaveLength(1)
    expect(await readdir(join(dir, STAGE_ID))).toEqual(['image.tar'])
    await unstageImage(dir, STAGE_ID)
    expect(await readdir(dir)).toEqual([])
  })

  it('blob altéré, image trop grande, identifiant de dépôt invalide : rien n\'est laissé', async () => {
    const reg = fakeRegistry(HOST)
    setRegistryTransport(reg.transport)
    const digest = reg.addImage('equipe/app', 'v1')
    const c = registryClient({ kind: 'oci', baseUrl: BASE, username: null, token: null })
    reg.corruptBlobs = true
    expect(await code(stageImage(c.oci, 'equipe/app', digest, dir, STAGE_ID))).toMatch(/E_REGISTRY_(DIGEST|TOO_LARGE)/)
    expect(await readdir(join(dir, STAGE_ID)).catch(() => [])).toEqual([])
    reg.corruptBlobs = false
    expect(await code(stageImage(c.oci, 'equipe/app', digest, dir, STAGE_ID, { maxBytes: 10 }))).toBe('E_REGISTRY_TOO_LARGE')
    expect(await code(stageImage(c.oci, 'equipe/app', digest, dir, '../evade'))).toBe('E_REGISTRY_REF')
    expect(await code(stageImage(c.oci, 'equipe/app', `sha256:${'0'.repeat(64)}`, dir, STAGE_ID))).toBe('E_REGISTRY_NOT_FOUND')
  })

  it('blob servi par redirection HTTPS (stockage objet) : suivi sans jeton, contenu vérifié', async () => {
    const reg = fakeRegistry(HOST)
    setRegistryTransport(reg.transport)
    const digest = reg.addImage('equipe/app', 'v1')
    reg.override = (u) => {
      const m = /^\/v2\/equipe\/app\/blobs\/(sha256:[0-9a-f]{64})$/.exec(u.pathname)
      if (m) return { status: 307, headers: { location: `${BASE}/stockage/${m[1]}` }, body: Readable.from([]) }
      const s = /^\/stockage\/(sha256:[0-9a-f]{64})$/.exec(u.pathname)
      if (s) {
        const b = reg.blobs.get('equipe/app')!.get(s[1]!)!
        return { status: 200, headers: { 'content-length': String(b.length) }, body: Readable.from([b]) }
      }
      return null
    }
    const c = registryClient({ kind: 'oci', baseUrl: BASE, username: null, token: null })
    await stageImage(c.oci, 'equipe/app', digest, dir, STAGE_ID)
    expect(reg.log.filter(l => l.startsWith('GET /stockage/'))).toHaveLength(2)
    reg.override = u => (u.pathname.includes('/blobs/') ? { status: 302, headers: { location: `http://${HOST}/en-clair` }, body: Readable.from([]) } : null)
    expect(await code(stageImage(c.oci, 'equipe/app', digest, dir, STAGE_ID))).toBe('E_REGISTRY_RESPONSE')
  })

  it('index multi-architecture : la plateforme de l\'appliance est retenue', async () => {
    const reg = fakeRegistry(HOST)
    setRegistryTransport(reg.transport)
    const want = appliancePlatform()
    const a = reg.addImage('equipe/app', 'arm')
    const b = reg.addImage('equipe/app', 'native')
    const man = (d: string) => reg.manifests.get('equipe/app')!.get(d)!
    const idx = Buffer.from(JSON.stringify({ schemaVersion: 2, mediaType: 'application/vnd.oci.image.index.v1+json', manifests: [
      { mediaType: 'application/vnd.oci.image.manifest.v1+json', digest: a, size: man(a).body.length, platform: { os: 'linux', architecture: want.architecture === 'arm64' ? 'amd64' : 'arm64' } },
      { mediaType: 'application/vnd.oci.image.manifest.v1+json', digest: b, size: man(b).body.length, platform: want },
    ] }))
    const { createHash } = await import('node:crypto')
    const d = `sha256:${createHash('sha256').update(idx).digest('hex')}`
    reg.manifests.get('equipe/app')!.set(d, { type: 'application/vnd.oci.image.index.v1+json', body: idx })
    const c = registryClient({ kind: 'oci', baseUrl: BASE, username: null, token: null })
    const out = await stageImage(c.oci, 'equipe/app', d, dir, STAGE_ID)
    expect(out.manifestDigest).toBe(b)
    const index = JSON.parse(untar(await readFile(out.path)).get('index.json')!.toString())
    expect(index.manifests[0].annotations[SOURCE_DIGEST_ANNOTATION]).toBe(d)
  })

  it('en-tête tar : nom long refusé, taille en octal', () => {
    const h = tarHeader('blobs/sha256/abc', 1234)
    expect(h.length).toBe(512)
    expect(h.subarray(124, 135).toString('ascii')).toBe((1234).toString(8).padStart(11, '0'))
    expect(() => tarHeader('x'.repeat(300), 1)).toThrow()
  })
})
