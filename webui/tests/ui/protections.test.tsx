// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Fonctions de protection (1.6.5, Q7).

import { act, fireEvent, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Protections, Sanitizer } from '#ui/pages/Protections'
import { callsTo, renderApp, resetApi, route, screen, settle, user } from './helpers'

const PROJECT = '0f8fad5b-d9cb-469f-a165-70867728950e'
const item = (over: Partial<Sanitizer> = {}): Sanitizer => ({
  id: 's1', project_id: PROJECT, project_name: 'Portail', language: 'python', cwe: 'CWE-89', function_name: 'liste_fermee', status: 'requested', reason: 'compare à une liste',
  expires_on: '2027-06-01', expired: false, requested_by: null, requested_via: '.scanoria.yml @ abc', requested_at: '2026-12-20T08:00:00Z', decided_by: null, ...over,
})
let data: Protections
const evidence = { open: 3, false_positive: 2, real: 0, examples: [{ id: 'f1', path: 'src/a.js', start_line: 4, label: 'false-positive' as const, reason: 'argument échappé' }] }
const click = async (el: HTMLElement) => {
  await act(async () => {
    fireEvent.click(el)
  })
  await settle()
}
const type = (label: RegExp, value: string) => act(async () => {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
})
const openDialog = () => screen.getAllByRole('dialog').find(d => (d as HTMLDialogElement).open)!
const button = (name: string) => within(openDialog()).getByRole('button', { name }) as HTMLButtonElement

beforeEach(() => {
  resetApi()
  data = {
    min_false_positives: 2,
    items: [item(), item({ id: 's2', function_name: 'echappe', status: 'approved', expired: true, decided_by: 'alice' })],
    suggestions: [{ language: 'javascript', cwe: 'CWE-78', function_name: 'quoteArg', ...evidence }],
  }
  route('GET', '/api/findings/summary', () => ({ projects: [{ project_id: PROJECT, project_name: 'Portail' }] }))
  route('GET', '/api/sanitizers', () => data)
  route('POST', '/api/sanitizers/evidence', () => evidence)
})
afterEach(() => vi.unstubAllGlobals())

describe('fonctions de protection', () => {
  it('tous les projets : listes seules ; un lecteur n’agit pas', async () => {
    data.suggestions = []
    const { container } = await renderApp('/findings/protections', { user: user('viewer') })
    expect(container.textContent).toContain('Choisissez un projet')
    expect(container.textContent).toContain('Demandée par .scanoria.yml @ abc')
    expect(container.textContent).toContain('Échue')
    expect(screen.queryByRole('button', { name: 'Ajouter une fonction' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Examiner' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Retirer' })).toBeNull()
  })

  it('proposition déclarée : preuve affichée, motif obligatoire', async () => {
    route('POST', '/api/sanitizers', () => ({ status: 'approved' }))
    await renderApp(`/findings/protections?project_id=${PROJECT}`, { user: user('admin') })
    await click(screen.getByTestId('declare-quoteArg'))
    expect(openDialog().textContent).toContain('3 résultats ouverts passent par cette fonction.')
    expect(button('Valider la fonction').getAttribute('aria-disabled') ?? String(button('Valider la fonction').disabled)).toBe('true')
    await type(/Pourquoi cette fonction protège/, 'met entre apostrophes')
    await click(button('Valider la fonction'))
    expect(callsTo('POST', '/api/sanitizers')[0]!.body).toMatchObject({ project_id: PROJECT, language: 'javascript', cwe: 'CWE-78', function_name: 'quoteArg', reason: 'met entre apostrophes' })
  })

  it('saisie à la main : nom contrôlé, vérification avant l’envoi', async () => {
    await renderApp(`/findings/protections?project_id=${PROJECT}`, { user: user('operator') })
    await click(screen.getByRole('button', { name: 'Ajouter une fonction' }))
    await type(/Nom de la fonction/, 'a(b)')
    expect(openDialog().textContent).toContain('Écrivez un nom de fonction')
    await type(/Nom de la fonction/, 'nettoie')
    expect(callsTo('POST', '/api/sanitizers/evidence')).toHaveLength(0)
    await click(button('Voir ce qui passe par elle'))
    expect(callsTo('POST', '/api/sanitizers/evidence')[0]!.body).toMatchObject({ function_name: 'nettoie' })
    expect(button('Demander la validation')).toBeTruthy()
  })

  it('décision et retrait par un administrateur', async () => {
    route('POST', '/api/sanitizers/s1/decision', () => ({ status: 'refused' }))
    route('DELETE', '/api/sanitizers/s2', () => ({ ok: true }))
    route('POST', '/api/sanitizers/evidence', () => ({ ...evidence, real: 1 }))
    await renderApp('/findings/protections', { user: user('admin') })
    await click(screen.getByTestId('decide-liste_fermee'))
    expect(openDialog().textContent).toContain('Un vrai défaut passe par cette fonction')
    await type(/Motif de la décision/, 'ne protège pas')
    await click(button('Refuser'))
    expect(callsTo('POST', '/api/sanitizers/s1/decision')[0]!.body).toEqual({ decision: 'refused', reason: 'ne protège pas' })
    await click(within(screen.getByTestId('protections-active')).getByRole('button', { name: 'Retirer' }))
    await click(button('Retirer'))
    expect(callsTo('DELETE', '/api/sanitizers/s2')).toHaveLength(1)
  })
})
