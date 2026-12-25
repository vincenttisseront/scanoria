// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Couverture du code (1.6.6, Q2).

import { act, fireEvent } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { languageCoverage, parseMeasuredCoverage } from '#shared/code-coverage'
import type { ProjectCoverage } from '#ui/pages/CodeCoverage'
import { renderApp, resetApi, route, screen, settle, user } from './helpers'

const ID = '0f8fad5b-d9cb-469f-a165-70867728950e'
const measured = parseMeasuredCoverage({
  languages: {
    python: { rules: 4, cwes: { 'CWE-89': 3 }, witness: { dir: 'app', found: { 'CWE-89': true } } },
    java: { rules: 2, cwes: { 'CWE-89': 1, 'CWE-78': 1 }, witness: { dir: 'lib', found: { 'CWE-89': false, 'CWE-78': false } } },
    go: { rules: 1, cwes: { 'CWE-22': 1, 'CWE-89': 1 }, witness: { dir: '.', found: { 'CWE-22': false, 'CWE-89': true } } },
    ruby: { rules: 1, cwes: {} },
  }, witness: 'done',
})!
const tools = [{ id: 'opengrep', languages: Object.keys(measured.languages), measured }, { id: 'kics', languages: ['hcl'] }]
const lang = (language: string, files?: number, suggested: string[] = []) => languageCoverage({ language, files }, tools, suggested)
let projects: ProjectCoverage[]

beforeEach(() => {
  resetApi()
  projects = [
    { project_id: ID, project_name: 'Portail', scan: { id: 's', number: 12, finished_at: '2026-12-24T08:00:00Z' }, unread_rules: 2, witness_failed: true,
      languages: [lang('rust', 5), lang('shell', 2, ['shellcheck']), languageCoverage({ language: 'kotlin' }, tools, ['sonar-scanner'], ['sonar-scanner']), lang('python', 8), lang('java'), lang('go'), lang('ruby'), lang('hcl')] },
    { project_id: 'p2', project_name: 'Neuf', scan: null, unread_rules: 0, witness_failed: false, languages: [] },
    { project_id: 'p3', project_name: 'Vert', scan: { id: 's3', number: 1, finished_at: '2026-12-24T08:00:00Z' }, unread_rules: 0, witness_failed: false, languages: [lang('python')] },
    { project_id: 'p4', project_name: 'Orange', scan: { id: 's4', number: 1, finished_at: '2026-12-24T08:00:00Z' }, unread_rules: 0, witness_failed: false, languages: [lang('java')] },
  ]
  route('GET', '/api/code-coverage', () => ({ projects }))
})
afterEach(() => vi.unstubAllGlobals())

describe('couverture du code', () => {
  it('tous les projets, puis le détail d’un projet', async () => {
    const { container } = await renderApp('/findings/coverage', { user: user('viewer') })
    expect(container.textContent).toContain('5 langage(s) couvert(s) sur 8 · sans règle : Rust, Shell, Kotlin')
    for (const s of ['Pas encore d’analyse terminée', 'Couvert', 'Témoin non retrouvé', 'Langage sans règle']) expect(container.textContent).toContain(s)
    await act(async () => {
      fireEvent.click(screen.getByTestId('open-p2'))
    })
    await settle()
    expect(container.textContent).toContain('Lancez une analyse complète du projet')
  })

  it('règles, témoins et langages sans règle', async () => {
    const { container } = await renderApp(`/findings/coverage?project_id=${ID}`, { user: user('admin') })
    const text = (id: string) => screen.getByTestId(id).textContent
    expect(text('coverage-rust')).toContain('Aucun module du catalogue n’a de règles pour ce langage')
    expect(text('coverage-shell')).toContain('shellcheck')
    expect(screen.getByRole('link', { name: 'Ouvrir le catalogue' })).toBeTruthy()
    expect(text('coverage-kotlin')).toContain('Sans résultat dans cette analyse : sonar-scanner')
    expect(text('coverage-kotlin')).toContain('Outil en échec')
    expect(text('coverage-kotlin')).not.toContain('Modules du catalogue')
    expect(text('flaw-python-sql')).toContain('Injection SQL : 3 règles ✓')
    expect(text('flaw-python-xss')).toContain('aucune règle')
    expect(text('coverage-java')).toContain('sans doute exclu par le fichier .semgrepignore')
    expect(text('coverage-go')).toContain('empêchent une partie des règles')
    expect(text('coverage-ruby')).toContain('Pas de défaut témoin pour ce langage')
    expect(text('coverage-hcl')).toContain('kics : nombre de règles inconnu')
    expect(container.textContent).toContain('2 règles dont le langage n’a pas pu être lu')
    expect(container.textContent).toContain('Essai des défauts témoins en échec')
  })

  it('erreur, et aucun projet', async () => {
    projects = []
    const { container } = await renderApp('/findings/coverage', { user: user('viewer') })
    expect(container.textContent).toContain('Aucun projet')
  })
})
