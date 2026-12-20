// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.4 (M6) : règles du serveur d'autorisation OAuth sans base de données
// (adresses de retour, audience, portées, PKCE, adresses privées, CIMD).

import { createHash } from 'node:crypto'
import { afterEach, describe, expect, it } from 'vitest'
import {
  OAuthError, authorizationServerMetadata, cimdUrl, cleanClientName, clientRedirect, isLoopbackRedirect, parseScopes,
  pkceMatches, privateAddress, protectedResourceMetadata, redirectMatches, refuseCimdAddress, resolveClient, resourceMatches,
  setCimdFetcher, validRedirectUri,
} from '../../server/mcp/oauth'
import type { Queryable } from '../../server/utils/db'

const b64url = (b: Buffer) => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

describe('OAuth du point MCP : règles (1.4.4)', () => {
  afterEach(() => setCimdFetcher(null))

  it('adresses de retour : HTTPS ou bouclage HTTP ; port libre sur le bouclage seulement', () => {
    expect(validRedirectUri('https://claude.exemple.test/cb')).toBe(true)
    expect(validRedirectUri('http://localhost/callback')).toBe(true)
    expect(validRedirectUri('http://127.0.0.1:3118/callback')).toBe(true)
    expect(validRedirectUri('http://[::1]:3118/callback')).toBe(true)
    for (const bad of ['http://client.exemple.test/cb', 'monapp://cb', 'https://u:p@client.exemple.test/cb', 'https://client.exemple.test/cb#x', 'pas une adresse', `https://x.exemple.test/${'a'.repeat(600)}`]) {
      expect(validRedirectUri(bad), bad).toBe(false)
    }
    expect(isLoopbackRedirect('http://localhost:1/x')).toBe(true)
    expect(isLoopbackRedirect('https://localhost/x')).toBe(false)
    const reg = ['http://localhost/callback', 'https://client.exemple.test/cb?a=1']
    expect(redirectMatches(reg, 'http://localhost:3118/callback')).toBe(true)
    expect(redirectMatches(reg, 'http://localhost/callback')).toBe(true)
    expect(redirectMatches(reg, 'http://localhost:3118/autre')).toBe(false)
    expect(redirectMatches(reg, 'http://127.0.0.1:3118/callback')).toBe(false)
    expect(redirectMatches(reg, 'https://client.exemple.test/cb?a=1')).toBe(true)
    expect(redirectMatches(reg, 'https://client.exemple.test/cb?a=2')).toBe(false)
    expect(redirectMatches(reg, 'https://client.exemple.test:444/cb?a=1')).toBe(false)
    expect(redirectMatches(reg, 'monapp://cb')).toBe(false)
  })

  it('audience (RFC 8707) : le seul point MCP de l\'appliance', () => {
    const e = 'https://analyse.exemple.test/mcp'
    expect(resourceMatches(e, e)).toBe(true)
    expect(resourceMatches('https://Analyse.Exemple.Test/mcp/', e)).toBe(true)
    for (const bad of ['http://analyse.exemple.test/mcp', 'https://analyse.exemple.test/', 'https://analyse.exemple.test/mcp?x=1', 'https://autre.exemple.test/mcp', 'https://analyse.exemple.test:8443/mcp', 'x']) {
      expect(resourceMatches(bad, e), bad).toBe(false)
    }
  })

  it('portées : lecture toujours, offline_access ignorée, portée inconnue refusée', () => {
    expect(parseScopes(undefined)).toEqual(['read'])
    expect(parseScopes('scan  offline_access')).toEqual(['read', 'scan'])
    expect(parseScopes('exception:request read scan')).toEqual(['read', 'scan', 'exception:request'])
    expect(() => parseScopes('read admin')).toThrow(OAuthError)
  })

  it('PKCE S256 : vecteur de la RFC 7636 et refus des formes invalides', () => {
    expect(pkceMatches('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')).toBe(true)
    const v = 'a'.repeat(43)
    const c = b64url(createHash('sha256').update(v).digest())
    expect(pkceMatches(v, c)).toBe(true)
    expect(pkceMatches(`${v}b`, c)).toBe(false)
    expect(pkceMatches('court', c)).toBe(false)
    expect(pkceMatches(v, 'abc')).toBe(false)
  })

  it('adresses privées refusées pour un document de métadonnées', () => {
    for (const a of ['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '100.64.0.1', '198.18.0.1', '0.1.2.3', 'fd00::1', 'fc12::1', '::ffff:10.0.0.1', '::ffff:a00:1', '[fd00::1]']) {
      expect(privateAddress(a), a).toBe(true)
    }
    for (const a of ['192.0.2.10', '198.51.100.7', '203.0.113.9', '172.32.0.1', '2001:db8::1']) {
      expect(privateAddress(a), a).toBe(false)
    }
    expect(refuseCimdAddress('127.0.0.1')).toBe(true)
    expect(refuseCimdAddress('169.254.169.254')).toBe(true)
    expect(refuseCimdAddress('192.0.2.10')).toBe(false)
  })

  it('client_id en forme de document : HTTPS, chemin, ni bouclage ni adresse privée', () => {
    expect(cimdUrl('https://outil.exemple.test/c.json')?.hostname).toBe('outil.exemple.test')
    for (const bad of ['http://outil.exemple.test/c.json', 'https://outil.exemple.test/', 'https://outil.exemple.test', 'https://u@outil.exemple.test/c', 'https://outil.exemple.test/c#f', 'https://10.0.0.2/c', 'https://127.0.0.1/c', 'https://localhost/c', 'https://a.localhost/c', 'https://OUTIL.exemple.test/c', 'nimporte']) {
      expect(cimdUrl(bad), bad).toBeNull()
    }
  })

  it('nom de client : texte nu, borné ; adresse de retour avec iss', () => {
    expect(cleanClientName('  Outil\u202E\u0007 X  ', 'repli')).toBe('Outil X')
    expect(cleanClientName('', 'repli')).toBe('repli')
    expect(cleanClientName(42, 'repli')).toBe('repli')
    expect(cleanClientName('x'.repeat(300), 'r')).toHaveLength(100)
    const u = new URL(clientRedirect('http://localhost:1/cb?keep=1', { code: 'c', state: null, error: undefined }, 'https://analyse.exemple.test'))
    expect([...u.searchParams.keys()]).toEqual(['keep', 'code', 'iss'])
  })

  it('métadonnées : ressource et serveur d\'autorisation', () => {
    expect(protectedResourceMetadata('https://a.exemple.test/mcp', 'https://a.exemple.test')).toMatchObject({ resource: 'https://a.exemple.test/mcp', authorization_servers: ['https://a.exemple.test'] })
    const m = authorizationServerMetadata('https://a.exemple.test')
    expect(m.grant_types_supported).toEqual(['authorization_code', 'refresh_token'])
    expect(m.response_types_supported).toEqual(['code'])
  })

  it('document de métadonnées : HTTP, type, JSON, adresses de retour vérifiés', async () => {
    const rows: unknown[][] = []
    const db = { query: async (sql: string, p: unknown[]) => {
      rows.push(p)
      return { rows: [], rowCount: 0 }
    } } as unknown as Queryable
    const id = 'https://outil.exemple.test/c.json'
    const answer = (status: number, contentType: string, body: string) => setCimdFetcher(async () => ({ status, contentType, body }))
    const expectRefused = async (msg: RegExp) => {
      await expect(resolveClient(db, id)).rejects.toThrow(msg)
    }
    answer(404, 'application/json', '{}')
    await expectRefused(/HTTP 404/)
    answer(200, 'text/html', '{}')
    await expectRefused(/not JSON/)
    answer(200, 'application/json', '{')
    await expectRefused(/invalid client metadata/)
    answer(200, 'application/json', JSON.stringify({ client_id: id, redirect_uris: ['http://outil.exemple.test/cb'] }))
    await expectRefused(/HTTPS or loopback/)
    setCimdFetcher(async () => {
      throw new Error('boom')
    })
    await expectRefused(/unreachable/)
    answer(200, 'application/vnd.oauth+json', JSON.stringify({ client_id: id, redirect_uris: ['https://outil.exemple.test/cb'] }))
    const c = await resolveClient(db, id)
    expect(c).toMatchObject({ kind: 'cimd', client_name: 'outil.exemple.test', redirect_uris: ['https://outil.exemple.test/cb'] })
    await expect(resolveClient(db, 'scc_inconnu')).rejects.toThrow(/client_id must be/)
  })
})
