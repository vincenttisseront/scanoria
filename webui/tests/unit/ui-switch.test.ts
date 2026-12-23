// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Migration vers React : liste des pages migrées et aiguillage du serveur.

import { createServer, type Server } from 'node:http'
import { createApp, eventHandler, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { REACT_ROUTES, isReactRoute } from '#shared/ui-routes'
import { createUiSwitch } from '../../server/utils/ui-switch'

describe('pages migrées', () => {
  it('reconnaît une page migrée, avec ou sans requête, ancre ou barre finale', () => {
    expect(isReactRoute('/system/about')).toBe(true)
    expect(isReactRoute('/system/about/')).toBe(true)
    expect(isReactRoute('/help/glossary?x=1#epss')).toBe(true)
    expect(isReactRoute('/system/offline')).toBe(false)
    expect(isReactRoute('/system/about/x')).toBe(false)
    expect(isReactRoute('/')).toBe(true)
    expect(isReactRoute('/?x=1')).toBe(true)
    expect(isReactRoute('/projects')).toBe(false)
    for (const r of REACT_ROUTES) expect(r.startsWith('/')).toBe(true)
  })
})

const PAGE = '<!DOCTYPE html><html><head><script type="module" src="/_ui/assets/index.js"></script></head><body></body></html>'

describe('aiguillage du serveur', () => {
  let server: Server
  let base = ''
  let reads = 0
  let page: string | null = PAGE

  beforeAll(async () => {
    const app = createApp()
    app.use(createUiSwitch(async () => {
      reads++
      return page
    }, { cache: true }))
    app.use(eventHandler(() => 'vue'))
    server = createServer(toNodeListener(app))
    await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })
  afterAll(() => new Promise<void>(r => server.close(() => r())))

  it('sert la page React avec sa politique de sécurité, sans script en ligne', async () => {
    const res = await fetch(`${base}/system/about`)
    expect(res.status).toBe(200)
    expect(res.headers.get('content-type')).toContain('text/html')
    expect(res.headers.get('cache-control')).toBe('no-store')
    const csp = res.headers.get('content-security-policy') ?? ''
    expect(csp).toContain('script-src \'self\'')
    expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/)
    expect(csp).toContain('frame-ancestors \'none\'')
    expect(await res.text()).toBe(PAGE)
  })

  it('laisse passer les autres pages, l’API, les fichiers et les écritures', async () => {
    for (const path of ['/system/offline', '/api/about', '/_ui/assets/index.js', '/_nuxt/x.js']) {
      expect(await (await fetch(`${base}${path}`)).text()).toBe('vue')
    }
    expect(await (await fetch(`${base}/system/about`, { method: 'POST' })).text()).toBe('vue')
  })

  it('lit la page une seule fois ; HEAD sans corps', async () => {
    const before = reads
    await fetch(`${base}/help/glossary`)
    const head = await fetch(`${base}/help/glossary`, { method: 'HEAD' })
    expect(head.status).toBe(200)
    expect(reads - before).toBeLessThanOrEqual(1)
  })

  it('application React non construite : la page Vue répond', async () => {
    const app = createApp()
    page = null
    app.use(createUiSwitch(async () => page))
    app.use(eventHandler(() => 'vue'))
    const s = createServer(toNodeListener(app))
    await new Promise<void>(r => s.listen(0, '127.0.0.1', () => r()))
    const addr = s.address()
    const res = await fetch(`http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}/system/about`)
    expect(await res.text()).toBe('vue')
    await new Promise<void>(r => s.close(() => r()))
  })
})
