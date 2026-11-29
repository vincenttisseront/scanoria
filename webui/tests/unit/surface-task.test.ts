// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I22 (0.10, chantier E) : tâche IA map-surface. Entrée faite de métadonnées
// seulement ; la sortie du modèle ne garde que des chemins et des ports de la
// cartographie ; garak, promptfoo, cibles LLM et scénarios seulement pour une
// application LLM (indice K7, jamais la parole du modèle) ; texte échappé.

import { describe, expect, it } from 'vitest'
import { knownPath, mapSurface, MapSurfaceOutput, surfaceInput, type SurfaceInput } from '../../server/ai/tasks/surface'
import type { SurfaceData } from '../../server/surface/parse'

function data(over: Partial<SurfaceData> = {}): SurfaceData {
  return {
    version: 1, scan_id: 's', module_version: '1.0.0', languages: ['python'],
    frameworks: [{ name: 'flask', language: 'python', files: 2 }],
    routes: [
      { method: 'GET', path: '/health', framework: 'flask', language: 'python', file: 'app.py', line: 3 },
      { method: 'POST', path: '/login', framework: 'flask', language: 'python', file: 'app.py', line: 9 },
      { method: 'POST', path: '/login', framework: 'flask', language: 'python', file: 'other.py', line: 2 },
      { method: 'ANY', path: '/api/items', framework: 'flask', language: 'python', file: 'api.py', line: 4 },
    ],
    entrypoints: [{ kind: 'listen', port: 5000, framework: 'flask', language: 'python', file: 'app.py', line: 20 }],
    forms: [{ method: 'POST', action: '/upload', fields: ['file'], file: 't.html', line: 1 }],
    openapi: [{ method: 'DELETE', path: '/api/items/{id}', operation_id: 'del', file: 'openapi.yaml', line: 5 }],
    llm_hint: false, totals: { routes: 4, entrypoints: 1, forms: 1, openapi: 1 }, truncated: false,
    ...over,
  }
}

const out = (over: Partial<MapSurfaceOutput> = {}): MapSurfaceOutput => ({
  summary: 'Application Flask avec connexion et téléversement.',
  targets: [
    { label: 'Application', kind: 'web', port: 5000, base_path: '/', reason: 'Port relevé' },
    { label: 'Inventée', kind: 'web', port: 1, base_path: '/inexistant', reason: 'x' },
    { label: 'Chat', kind: 'llm', port: null, base_path: '/', reason: 'x' },
  ],
  paths: [
    { method: 'POST', path: '/login', priority: 'high', reason: 'Authentification' },
    { method: 'POST', path: '/login', priority: 'high', reason: 'doublon' },
    { method: 'GET', path: '/invented/admin', priority: 'high', reason: 'inventé' },
    { method: 'POST', path: '/upload', priority: 'medium', reason: 'Téléversement <img src=x>' },
    { method: 'DELETE', path: '/api/items', priority: 'low', reason: 'ANY couvre DELETE' },
  ],
  profile: { modules: ['zap', 'garak', 'promptfoo', 'zap'], reason: 'Application web' },
  scenarios: [{ title: 'Injection', goal: 'Contourner les consignes' }],
  ...over,
})

describe('surfaceInput', () => {
  it('métadonnées seulement, routes dédupliquées, écritures d\'abord', () => {
    const i = surfaceInput(data())
    expect(i.routes.map(r => `${r.method} ${r.path}`)).toEqual(['ANY /api/items', 'POST /login', 'GET /health'])
    expect(JSON.stringify(i)).not.toContain('app.py')
    expect(i.entrypoints).toEqual([{ kind: 'listen', port: 5000, framework: 'flask' }])
    expect(i.truncated).toBe(true)
  })

  it('valeur à l\'allure de secret masquée avant envoi', () => {
    const token = ['ghp', '_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('')
    const i = surfaceInput(data({ routes: [{ method: 'GET', path: `/hook/${token}`, framework: 'flask', language: null, file: 'a.py', line: 1 }] }))
    expect(JSON.stringify(i)).not.toContain(token)
  })
})

describe('knownPath', () => {
  const i: SurfaceInput = surfaceInput(data())
  it('chemin exact de la cartographie, ANY des deux côtés', () => {
    expect(knownPath(i, 'POST', '/login')).toEqual({ method: 'POST', path: '/login' })
    expect(knownPath(i, 'DELETE', '/api/items')).toEqual({ method: 'DELETE', path: '/api/items' })
    expect(knownPath(i, 'ANY', '/login')).toEqual({ method: 'POST', path: '/login' })
    expect(knownPath(i, 'POST', '/upload')).toEqual({ method: 'POST', path: '/upload' })
    expect(knownPath(i, 'GET', '/login')).toBeNull()
    expect(knownPath(i, 'GET', '/invented')).toBeNull()
  })
})

describe('finalize', () => {
  it('application ordinaire : rien d\'inventé, rien de LLM, texte échappé', () => {
    const f = mapSurface.finalize(out(), surfaceInput(data()))
    expect(f.paths.map(p => `${p.method} ${p.path}`)).toEqual(['POST /login', 'POST /upload', 'DELETE /api/items'])
    expect(f.targets.map(t => t.label)).toEqual(['Application', 'Inventée'])
    expect(f.targets[0]).toMatchObject({ port: 5000, base_path: '/' })
    expect(f.targets[1]).toMatchObject({ port: null, base_path: '/' })
    expect(f.profile.modules).toEqual(['zap'])
    expect(f.scenarios).toEqual([])
    expect(JSON.stringify(f)).not.toContain('<img')
    expect(MapSurfaceOutput.safeParse(f).success).toBe(true)
    expect(mapSurface.accept!(f, surfaceInput(data()))).toBe(true)
  })

  it('le modèle qui déclare lui-même une cible LLM ne débloque ni garak ni les scénarios', () => {
    const f = mapSurface.finalize(out({ targets: [{ label: 'Chat', kind: 'llm', port: null, base_path: '/', reason: 'x' }], profile: { modules: ['garak'], reason: 'r' } }), surfaceInput(data()))
    expect(f.targets).toEqual([])
    expect(f.profile.modules).toEqual(['zap'])
    expect(f.scenarios).toEqual([])
  })

  it('application LLM (indice K7) : garak, promptfoo et scénarios gardés', () => {
    const f = mapSurface.finalize(out(), surfaceInput(data({ llm_hint: true })))
    expect(f.profile.modules).toEqual(['zap', 'garak', 'promptfoo'])
    expect(f.targets.some(t => t.kind === 'llm')).toBe(true)
    expect(f.scenarios).toHaveLength(1)
  })

  it('base_path : préfixe d\'un chemin connu gardé, sinon racine', () => {
    const f = mapSurface.finalize(out({ targets: [{ label: 'API', kind: 'api', port: null, base_path: '/api', reason: 'x' }] }), surfaceInput(data()))
    expect(f.targets[0]!.base_path).toBe('/api')
  })

  it('instructions dans les deux langues, schéma JSON strict', () => {
    expect(mapSurface.instruction('fr')).toContain('passif')
    expect(mapSurface.instruction('en')).toContain('passive')
    expect((mapSurface.jsonSchema as { additionalProperties: boolean }).additionalProperties).toBe(false)
  })
})
