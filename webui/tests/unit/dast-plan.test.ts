// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DAST (0.10, chantier A) sans base : URL d'une cible (mêmes règles que le
// helper), résolution du plan avec ou sans cible (catégorie non applicable),
// bloc dast de la tâche et du résultat du runner (contrats 49 et 50).

import { randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { dastUrlInsecure, parseDastUrl } from '#shared/dast'
import { resolveProfile, type PlanCatalogEntry } from '../../server/scans/plan'
import { scanJobSchema, scanResultSchema } from '../../server/scans/contract'
import type { InstalledModule } from '../../server/utils/catalog'

describe('URL d’une cible DAST', () => {
  it('acceptées : https ou http, nom complet ou IPv4 canonique, port et chemin', () => {
    expect(parseDastUrl('https://recette.exemple.test/')).toEqual({ scheme: 'https', host: 'recette.exemple.test', port: 443 })
    expect(parseDastUrl('https://Recette.Exemple.test:8443/app?x=1#y')).toEqual({ scheme: 'https', host: 'recette.exemple.test', port: 8443 })
    expect(parseDastUrl('http://198.51.100.20')).toEqual({ scheme: 'http', host: '198.51.100.20', port: 80 })
    expect(dastUrlInsecure('http://198.51.100.20')).toBe(true)
    expect(dastUrlInsecure('https://recette.exemple.test/')).toBe(false)
  })

  it('refusées : identifiants, IPv6, nom court, IPv4 non canonique, port, espace, schéma', () => {
    for (const url of [
      'https://user:pw@recette.exemple.test/', 'https://[2001:db8::1]/', 'https://intranet/', 'https://010.0.0.1/', 'https://198.51.100.256/',
      'https://recette.exemple.test:0/', 'https://recette.exemple.test:70000/', 'https://recette.exemple.test:/', 'https://recette.exemple.test/a b',
      'ftp://recette.exemple.test/', 'https://recette.exemple.test?x', 'https://-a.exemple.test/', `https://${'a'.repeat(64)}.exemple.test/`,
      `https://recette.exemple.test/${'a'.repeat(600)}`, 'https://recette.exemple.test/é',
    ]) expect(parseDastUrl(url), url).toBeNull()
  })
})

describe('plan : modules dast et cible', () => {
  const installed = (id: string): InstalledModule => ({
    id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {}, testbed: null, route: null, last_error: null,
  })
  const entry = (id: string, categories: string[]): PlanCatalogEntry => ({
    id, version: '1.0.0', type: 'scanner', categories, image: `ghcr.io/exemple/${id}@sha256:${'a'.repeat(64)}`,
    restrictions: 'none', feeds: [], outputs: ['sarif'], options: null, scan: { inputs: ['repo', 'archive'], timeout_s: 600 },
  })
  const catalog = new Map([['gitleaks', ['secrets']], ['zap', ['dast']], ['nuclei', ['dast']]].map(([id, c]) => [`${id}@1.0.0`, entry(id as string, c as string[])]))
  const input = (over: Partial<Parameters<typeof resolveProfile>[0]> = {}) => ({
    profile: { id: randomUUID(), slug: 'release', categories: ['secrets', 'dast'], include_modules: [], exclude_modules: [] },
    sourceKind: 'git' as const, projectLicense: null, installed: ['gitleaks', 'zap', 'nuclei'].map(installed), catalog, ...over,
  })

  it('sans cible : modules dast écartés, catégorie non applicable (jamais un trou « no-module »)', () => {
    const r = resolveProfile(input())
    expect(r.modules.map(m => m.id)).toEqual(['gitleaks'])
    expect(r.gaps).toEqual([{ kind: 'not-applicable', category: 'dast', module: null, reason: 'no-dast-target' }])
  })

  it('avec cible : modules dast planifiés, aucun trou', () => {
    const r = resolveProfile(input({ dastTarget: true }))
    expect(r.modules.map(m => m.id)).toEqual(['gitleaks', 'nuclei', 'zap'])
    expect(r.gaps).toEqual([])
  })

  it('module dast inclus explicitement sans cible : non applicable, pas « non installé »', () => {
    const r = resolveProfile(input({ profile: { id: randomUUID(), slug: 'perso', categories: ['secrets'], include_modules: ['zap'], exclude_modules: [] } }))
    expect(r.modules.map(m => m.id)).toEqual(['gitleaks'])
    expect(r.gaps).toEqual([{ kind: 'not-applicable', category: 'dast', module: null, reason: 'no-dast-target' }])
  })

  it('catégorie dast sans module installé, avec cible : trou de couverture normal', () => {
    const r = resolveProfile(input({ dastTarget: true, installed: [installed('gitleaks')] }))
    expect(r.gaps).toEqual([{ kind: 'profile-category', category: 'dast', module: null, reason: 'no-module' }])
  })
})

describe('contrats : bloc dast de la tâche et du résultat', () => {
  const base = {
    schema: 1, id: randomUUID(), scan_id: randomUUID(), created_at: '2026-11-29T10:00:00Z',
    source: { kind: 'archive', upload_id: randomUUID() }, modules: [{ id: 'zap', version: '2.17.1' }],
  }
  const dast = { target_id: randomUUID(), url: 'https://recette.exemple.test/', mode: 'passive' }

  it('tâche : cible, mode, en-tête « Nom: valeur » facultatif', () => {
    expect(scanJobSchema.safeParse({ ...base, dast }).success).toBe(true)
    expect(scanJobSchema.safeParse({ ...base, dast: { ...dast, auth_header: 'Cookie: session=abc' } }).success).toBe(true)
    for (const bad of [
      { ...dast, mode: 'agressif' }, { ...dast, url: 'https://u@recette.exemple.test/' }, { ...dast, url: 'ftp://recette.exemple.test/' },
      { ...dast, auth_header: 'Cookie session' }, { ...dast, auth_header: 'Cookie: a\nb' }, { ...dast, extra: 1 },
    ]) expect(scanJobSchema.safeParse({ ...base, dast: bad }).success, JSON.stringify(bad)).toBe(false)
  })

  it('résultat : cible, mode effectif, adresses ouvertes et port (G11)', () => {
    const result = {
      schema: 1, id: randomUUID(), scan_id: randomUUID(), status: 'ok', started_at: '2026-11-29T10:00:00Z', finished_at: '2026-11-29T10:05:00Z',
      source: { kind: 'archive', commit: null, history: 'none', files: 0, bytes: 0, skipped: [] },
      modules: [{
        id: 'zap', version: '2.17.1', status: 'ok', image_digest: `sha256:${'b'.repeat(64)}`, feeds: [], outputs: { sarif: 'zap/result.sarif' }, log: 'zap/module.log',
        dast: { ...dast, addresses: ['192.0.2.10'], port: 443 },
      }],
    }
    expect(scanResultSchema.safeParse(result).success).toBe(true)
    result.modules[0]!.dast = { ...dast, addresses: ['192.0.2.10'], port: 0 }
    expect(scanResultSchema.safeParse(result).success).toBe(false)
  })
})
