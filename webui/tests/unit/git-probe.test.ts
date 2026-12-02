// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Test de connexion d'un dépôt (1.1) : lecture de l'annonce « smart HTTP »,
// jeton en Basic, erreurs classées (accès refusé, page HTML), jamais le jeton.

import { afterEach, describe, expect, it } from 'vitest'
import { ForgeError, setForgeTransport } from '../../server/forges/http'
import { parseAdvertisement, probeHttpsRepo } from '../../server/projects/git-probe'

const pkt = (s: string) => `${(s.length + 4).toString(16).padStart(4, '0')}${s}`
const SHA = 'a'.repeat(40)
const ADV = pkt('# service=git-upload-pack\n') + '0000'
  + pkt(`${SHA} HEAD\0multi_ack symref=HEAD:refs/heads/trunk agent=git/2\n`)
  + pkt(`${SHA} refs/heads/feature\n`) + pkt(`${SHA} refs/heads/trunk\n`) + pkt(`${SHA} refs/tags/v1\n`) + '0000'

afterEach(() => setForgeTransport())

describe('annonce des références', () => {
  it('branches et branche par défaut (symref HEAD)', () => {
    expect(parseAdvertisement(Buffer.from(ADV))).toEqual({ default_branch: 'trunk', branches: ['feature', 'trunk'] })
  })

  it('sans symref : main, sinon la première branche', () => {
    const body = pkt('# service=git-upload-pack\n') + '0000' + pkt(`${SHA} refs/heads/dev\n`) + pkt(`${SHA} refs/heads/main\n`) + '0000'
    expect(parseAdvertisement(Buffer.from(body)).default_branch).toBe('main')
  })

  it('refuse une réponse qui n’est pas une annonce', () => {
    expect(() => parseAdvertisement(Buffer.from('<html>login</html>'))).toThrow(ForgeError)
    expect(() => parseAdvertisement(Buffer.from('zzzz'))).toThrow(ForgeError)
  })
})

describe('requête', () => {
  it('jeton en Basic, URL info/refs, branches renvoyées', async () => {
    let seen: { url: string, auth: string | null } | null = null
    setForgeTransport(async (url, init) => {
      seen = { url, auth: new Headers(init.headers).get('authorization') }
      return new Response(ADV, { status: 200, headers: { 'content-type': 'application/x-git-upload-pack-advertisement' } })
    })
    const r = await probeHttpsRepo('https://git.exemple.test/equipe/app.git', { token: 'jeton-de-test' })
    expect(r.branches).toEqual(['feature', 'trunk'])
    expect(seen!.url).toBe('https://git.exemple.test/equipe/app.git/info/refs?service=git-upload-pack')
    expect(seen!.auth).toBe(`Basic ${Buffer.from('oauth2:jeton-de-test').toString('base64')}`)
  })

  it('accès refusé : E_FORGE_AUTH, sans le jeton dans le message', async () => {
    setForgeTransport(async () => new Response('', { status: 401 }))
    const err = await probeHttpsRepo('https://git.exemple.test/equipe/app.git', { token: 'jeton-secret' }).catch((e: unknown) => e) as ForgeError
    expect(err.code).toBe('E_FORGE_AUTH')
    expect(String(err.message)).not.toContain('jeton-secret')
  })

  it('page HTML (connexion requise ou serveur sans smart HTTP) : E_FORGE_RESPONSE', async () => {
    setForgeTransport(async () => new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } }))
    const err = await probeHttpsRepo('https://git.exemple.test/equipe/app.git').catch((e: unknown) => e) as ForgeError
    expect(err.code).toBe('E_FORGE_RESPONSE')
  })
})
