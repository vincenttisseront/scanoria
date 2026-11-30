// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Durcissement HTTP de la console (1.0, chantier E, docs/SECURITE.md H08) :
// en-têtes de l'API, attributs du cookie de session, CSRF, même origine,
// limite de débit de la connexion, réponse identique pour tout échec.

import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Harness } from '../helpers/console-harness'
import { FixedWindowLimiter, loginLimiter } from '../../server/utils/ratelimit'
import { createUser } from '../../server/utils/users'

const PASSWORD = 'hardening-long-password'

describe.skipIf(!DATABASE_URL)('durcissement HTTP de la console', () => {
  let h: Harness

  beforeAll(async () => {
    h = await startHarness('hardening')
    await createUser(h.db.pool, { username: 'durci', role: 'operator', password: PASSWORD, mustChangePassword: false })
  })

  afterAll(async () => {
    await h?.close()
  })

  const login = (ip: string, password = PASSWORD, username = 'durci') => h.call('/api/auth/login', {
    method: 'POST', json: { username, password }, headers: { 'x-real-ip': ip },
  })

  it('API : réponses jamais mises en cache, type jamais deviné', async () => {
    for (const path of ['/api/health', '/api/auth/session', '/api/state']) {
      const res = await h.call(path)
      expect(res.headers.get('cache-control'), path).toBe('no-store')
      expect(res.headers.get('x-content-type-options'), path).toBe('nosniff')
    }
  })

  it('cookie de session : __Host-, Secure, HttpOnly, SameSite=Strict, Path=/, sans Domain', async () => {
    const res = await login('203.0.113.20')
    expect(res.status).toBe(200)
    const cookie = res.headers.get('set-cookie') ?? ''
    expect(cookie.startsWith('__Host-scanoria_session=')).toBe(true)
    const attrs = cookie.split(';').slice(1).map(a => a.trim().toLowerCase())
    expect(attrs).toEqual(expect.arrayContaining(['secure', 'httponly', 'samesite=strict', 'path=/']))
    expect(attrs.some(a => a.startsWith('domain='))).toBe(false)
    expect(attrs.some(a => a.startsWith('expires='))).toBe(true)
    // Le jeton n'apparaît jamais dans le corps : seul le jeton CSRF y est.
    expect(res.text).not.toContain(cookie.split(';')[0]!.split('=')[1]!)
  })

  it('déconnexion : cookie effacé avec les mêmes attributs, session révoquée', async () => {
    const client = await h.login('durci-logout', 'viewer')
    const res = await h.call('/api/auth/logout', { method: 'POST', client })
    expect(res.status).toBe(200)
    const cookie = (res.headers.get('set-cookie') ?? '').toLowerCase()
    expect(cookie).toMatch(/^__host-scanoria_session=;/)
    expect(cookie).toContain('max-age=0')
    expect(cookie).toContain('secure')
    expect(cookie).toContain('httponly')
    expect((await h.call('/api/state', { client })).status).toBe(401)
  })

  it('CSRF : une requête qui modifie sans jeton CSRF est refusée', async () => {
    const client = await h.login('durci-csrf', 'admin')
    const res = await h.call('/api/account', { method: 'PATCH', json: { locale: 'en' }, headers: { cookie: client.cookie } })
    expect(res.status).toBe(403)
    expect(res.data.data?.code).toBe('E_CSRF')
    const wrong = await h.call('/api/account', { method: 'PATCH', json: { locale: 'en' }, headers: { 'cookie': client.cookie, 'x-csrf-token': 'x'.repeat(43) } })
    expect(wrong.data.data?.code).toBe('E_CSRF')
    expect((await h.call('/api/account', { method: 'PATCH', json: { locale: 'en' }, client })).status).toBe(200)
  })

  it('même origine : Origin étrangère ou Sec-Fetch-Site cross-site refusés, même avec une session', async () => {
    const client = await h.login('durci-origin', 'admin')
    const hostile: Record<string, string>[] = [{ origin: 'https://autre.exemple.test' }, { 'sec-fetch-site': 'cross-site' }, { 'sec-fetch-site': 'same-site' }, { origin: 'null' }]
    for (const headers of hostile) {
      const res = await h.call('/api/account', { method: 'PATCH', json: { locale: 'fr' }, client, headers })
      expect(res.status, JSON.stringify(headers)).toBe(403)
      expect(res.data.data?.code).toBe('E_ORIGIN')
    }
    const same = await h.call('/api/account', { method: 'PATCH', json: { locale: 'fr' }, client, headers: { 'host': 'analyse.exemple.test', 'origin': 'https://analyse.exemple.test', 'sec-fetch-site': 'same-origin' } })
    expect(same.status).toBe(200)
  })

  it('échec de connexion : même réponse pour un compte inconnu et un mauvais mot de passe', async () => {
    const unknown = await login('203.0.113.30', 'peu-importe-long', 'inconnu')
    const wrong = await login('203.0.113.31', 'mauvais-mot-de-passe')
    expect(unknown.status).toBe(401)
    expect(wrong.status).toBe(401)
    expect(unknown.data).toEqual(wrong.data)
    expect(unknown.data.data?.code).toBe('E_INVALID_CREDENTIALS')
  })

  it('connexion limitée par adresse : 20 tentatives par 10 minutes, puis 429 avec Retry-After', async () => {
    // Appels en mémoire, sans socket : l'adresse du client est « unknown »
    // (X-Real-IP n'est cru que derrière nginx, sur la boucle locale).
    const key = 'unknown'
    loginLimiter.reset(key)
    try {
      for (let i = 0; i < 20; i++) expect((await login('203.0.113.77', `mauvais-${i}-mot-de-passe`)).status).toBe(401)
      const blocked = await login('203.0.113.77')
      expect(blocked.status).toBe(429)
      expect(blocked.data.data?.code).toBe('E_RATE_LIMITED')
      expect(Number(blocked.headers.get('retry-after'))).toBeGreaterThan(0)
      // Même le bon mot de passe est refusé tant que la fenêtre court.
      expect(blocked.headers.get('set-cookie')).toBeNull()
    }
    finally {
      loginLimiter.reset(key)
    }
  })

  it('limiteur : une adresse bloquée ne bloque pas les autres, levée à l\'échéance', () => {
    const limiter = new FixedWindowLimiter(2, 1000)
    expect([limiter.hit('a', 0), limiter.hit('a', 1), limiter.hit('a', 2)]).toEqual([true, true, false])
    expect(limiter.hit('b', 2)).toBe(true)
    expect(limiter.isBlocked('a', 3)).toBe(true)
    expect(limiter.retryAfterSeconds('a', 3)).toBe(1)
    expect(limiter.hit('a', 1000)).toBe(true)
  })
})
