// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Politique de sécurité du contenu de la console (1.0, chantier E) : empreintes
// des scripts en ligne, aucune source extérieure, crochet du greffon Nitro qui
// pose l'en-tête sur les pages HTML seulement.

import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { consoleCsp, inlineScriptHashes, setCspHeader } from '../../server/utils/csp'

const sha = (s: string) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`

const PAGE = [
  '<!DOCTYPE html><html><head>',
  '<script type="importmap">{"imports":{"#entry":"/_nuxt/a.js"}}</script>',
  '<script type="module" src="/_nuxt/a.js" crossorigin></script>',
  '<script>"use strict";(()=>{document.documentElement.classList.add("dark")})()</script>',
  '</head><body><div id="__nuxt"></div>',
  '<script>window.__NUXT__={};window.__NUXT__.config={public:{}}</script>',
  '<script type="application/json" id="__NUXT_DATA__">[{"serverRendered":1},false]</script>',
  '<SCRIPT TYPE=\'application/ld+json\'>{}</SCRIPT>',
  '</body></html>',
].join('')

describe('CSP : scripts en ligne', () => {
  it('empreinte de chaque script exécutable, jamais des données ni des scripts externes', () => {
    const hashes = inlineScriptHashes(PAGE)
    expect(hashes).toHaveLength(3)
    expect(hashes).toContain(sha('{"imports":{"#entry":"/_nuxt/a.js"}}'))
    expect(hashes).toContain(sha('window.__NUXT__={};window.__NUXT__.config={public:{}}'))
    expect(hashes).not.toContain(sha('[{"serverRendered":1},false]'))
    expect(hashes).not.toContain(sha(''))
  })

  it('empreintes dédoublonnées et triées (en-tête stable)', () => {
    const twice = `${PAGE}<script>window.__NUXT__={};window.__NUXT__.config={public:{}}</script>`
    expect(inlineScriptHashes(twice)).toEqual(inlineScriptHashes(PAGE))
    expect([...inlineScriptHashes(PAGE)].sort((a, b) => a.localeCompare(b))).toEqual(inlineScriptHashes(PAGE))
  })

  it('balise de fin avec espaces ou attributs (</script >) : le script est bien isolé', () => {
    const page = '<!DOCTYPE html><script>a()</script ><p>x</p><script>b()</SCRIPT\tfoo=1>'
    expect(inlineScriptHashes(page)).toEqual([sha('a()'), sha('b()')].sort((x, y) => x.localeCompare(y)))
  })

  it('page sans script en ligne : script-src \'self\' seul', () => {
    expect(consoleCsp('<!DOCTYPE html><p>x</p>')).toContain('script-src \'self\';')
  })
})

describe('CSP : directives', () => {
  const csp = consoleCsp(PAGE)
  const directive = (name: string) => csp.split('; ').find(d => d.startsWith(`${name} `)) ?? ''

  it('scripts : la console et les empreintes seulement, jamais unsafe-inline ni unsafe-eval', () => {
    const script = directive('script-src')
    expect(script.startsWith('script-src \'self\' \'sha256-')).toBe(true)
    expect(script).not.toMatch(/unsafe|\*|https?:|data:/)
  })

  it('aucune origine extérieure, aucun cadre, aucun objet, aucune base', () => {
    expect(directive('default-src')).toBe('default-src \'self\'')
    expect(directive('connect-src')).toBe('connect-src \'self\'')
    expect(directive('object-src')).toBe('object-src \'none\'')
    expect(directive('frame-ancestors')).toBe('frame-ancestors \'none\'')
    expect(directive('base-uri')).toBe('base-uri \'none\'')
    expect(directive('form-action')).toBe('form-action \'self\'')
    expect(csp).not.toMatch(/https?:\/\//)
  })
})

describe('crochet render:response : en-tête des pages HTML', () => {
  it('page HTML : en-tête posé avec les empreintes de la page servie', () => {
    const response = { body: PAGE, headers: {} as Record<string, string> }
    setCspHeader(response)
    expect(response.headers['content-security-policy']).toBe(consoleCsp(PAGE))
  })

  it('réponse non HTML, flux ou sans en-têtes : rien n\'est ajouté', () => {
    for (const body of ['{"ok":true}', undefined, new Uint8Array([60])]) {
      const response = { body, headers: {} as Record<string, string> }
      setCspHeader(response)
      expect(response.headers).toEqual({})
    }
    expect(() => setCspHeader({ body: PAGE })).not.toThrow()
  })
})
