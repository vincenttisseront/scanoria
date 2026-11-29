// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Panneau « Surface d'attaque » (0.10, I22) : cartographie statique, propositions
// marquées IA avec le modèle, « déclarer cette cible » réservé à un
// administrateur et ouvrant la modale des cibles DAST pré-remplie, demande de
// propositions avec indicateur d'attente, sans connecteur, projet exclu,
// vide, anglais.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import SurfaceProjectPanel from '~/components/surface/ProjectPanel.vue'

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const path = '/api/projects/p1/surface'
const routes = Array.from({ length: 55 }, (_, i) => ({ method: i ? 'GET' : 'POST', path: i ? `/r${i}` : '/login', framework: 'flask', file: 'app.py', line: i + 1 }))
function view(over: Record<string, unknown> = {}) {
  return {
    surface: {
      id: 'sf1', commit_sha: 'c'.repeat(40), created_at: '2026-11-29T10:00:00Z',
      data: {
        languages: ['python'], frameworks: [{ name: 'flask', language: 'python', files: 1 }],
        routes, entrypoints: [{ kind: 'listen', port: 5000, framework: 'flask', file: 'app.py', line: 9 }],
        forms: [{ method: 'POST', action: null, fields: ['username', 'password'], file: 'login.html', line: 3 }],
        openapi: [{ method: 'DELETE', path: '/api/items/{id}', operation_id: 'del', file: 'openapi.yaml', line: 4 }],
        llm_hint: true, totals: { routes: 55, entrypoints: 1, forms: 1, openapi: 1 }, truncated: true,
      },
    },
    ai: {
      connector: true, opt_out: false, status: 'done', task_id: 'k1', model: 'modele-local:14b', model_digest: `sha256:${'d'.repeat(64)}`, finished_at: null,
      output: {
        summary: 'Application Flask avec connexion.',
        targets: [{ label: 'Application principale', kind: 'web', port: 5000, base_path: '/', reason: 'Port relevé' }, { label: 'Assistant', kind: 'llm', port: null, base_path: '/', reason: 'Inventaire K7' }],
        paths: [{ method: 'POST', path: '/login', priority: 'high', reason: 'Authentification' }],
        profile: { modules: ['zap', 'garak'], reason: 'Application web et LLM' },
        scenarios: [{ title: 'Injection d’invite', goal: 'Faire révéler la consigne système' }],
      },
    },
    targets: [{ id: 'x1', name: 'recette-1', url: 'https://pr-1.recette.exemple.test/', state: 'expired', kind: 'ephemeral', created_via: 'recette' }],
    ...over,
  }
}

describe('surface d\'attaque', () => {
  it('cartographie, propositions marquées IA, déclaration pré-remplie pour un administrateur', async () => {
    route('GET', path, () => view())
    await mountIn(SurfaceProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    const text = bodyText()
    expect(text).toContain('55 routes, 1 opérations OpenAPI, 1 formulaires ; ports : 5000')
    expect(text).toContain('application LLM probable')
    expect(text).toContain('Cartographie tronquée')
    expect(document.body.querySelectorAll('[data-testid="surface-route"]')).toHaveLength(50)
    await click(button('Afficher 5 de plus'))
    expect(document.body.querySelectorAll('[data-testid="surface-route"]')).toHaveLength(55)
    expect(text).toContain('(même page)')
    expect(text).toContain('Proposé par IA (modele-local:14b (sha256:dddddddddddd))')
    expect(text).toContain('prioritaire')
    expect(text).toContain('zap, garak · mode passif')
    expect(text).toContain('Injection d’invite')
    expect(text).toContain('expirée')
    expect(text).toContain('éphémère')
    expect(document.body.querySelectorAll('[data-testid="surface-target"]')).toHaveLength(2)
    await click(document.body.querySelectorAll('[data-testid="surface-declare"]')[0]!)
    const dlg = document.body.querySelector('[role="dialog"]')
    expect(dlg).not.toBeNull()
    expect((dlg!.querySelector('input') as HTMLInputElement).value).toBe('application-principale')
    // Rien n'est enregistré sans le clic de l'administrateur dans la modale.
    expect(callsTo('POST', '/api/dast/targets')).toHaveLength(0)
  })

  it('opérateur : propositions redemandées avec attente, aucune déclaration possible', async () => {
    setUser('operator')
    let status = 'done'
    route('GET', path, () => view({ ai: { ...view().ai, status, output: status === 'done' ? view().ai.output : null } }))
    route('POST', `${path}/proposals`, () => {
      status = 'queued'
      return { task_id: 'k2' }
    })
    await mountIn(SurfaceProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    expect(document.body.querySelector('[data-testid="surface-declare"]')).toBeNull()
    await click(document.body.querySelector('[data-testid="surface-ask"]')!)
    await settle()
    expect(callsTo('POST', `${path}/proposals`)).toHaveLength(1)
    expect(bodyText()).toContain('Propositions en cours de calcul')
    expect(document.body.querySelector('[data-testid="surface-ai"] .animate-spin')).not.toBeNull()
  })

  it('sans connecteur, projet exclu, erreur, vide ; lecteur sans bouton', async () => {
    setUser('viewer')
    let v: Record<string, unknown> = view({ ai: { ...view().ai, connector: false, output: null, status: 'none' } })
    route('GET', path, () => v)
    const w = await mountIn(SurfaceProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    expect(bodyText()).toContain('Connecteur IA inactif')
    expect(document.body.querySelector('[data-testid="surface-ask"]')).toBeNull()
    w.unmount()
    clearBody()
    v = view({ ai: { ...view().ai, opt_out: true, output: null, status: 'none' } })
    await mountIn(SurfaceProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    expect(bodyText()).toContain('aucun envoi à l’IA')
    clearBody()
    v = view({ ai: { ...view().ai, output: null, status: 'error' } })
    await mountIn(SurfaceProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    expect(bodyText()).toContain('n’ont pas pu être calculées')
    clearBody()
    v = { surface: null, ai: { connector: false, opt_out: false, status: 'none', output: null }, targets: [] }
    await mountIn(SurfaceProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    expect(document.body.querySelector('[data-testid="surface-empty"]')).not.toBeNull()
  })

  it('anglais', async () => {
    await setLocale('en')
    route('GET', path, () => view())
    await mountIn(SurfaceProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    expect(bodyText()).toContain('Attack surface')
    expect(bodyText()).toContain('Proposed by AI')
    expect(bodyText()).toContain('Declare this target')
  })
})
