// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Preuves croisées (1.6.14, Q10).

import { beforeEach, describe, expect, it } from 'vitest'
import type { Proof, ProofOverview } from '#shared/proofs'
import { apiFail, callsTo, renderApp, resetApi, route, screen } from './helpers'

const P = '0f8fad5b-d9cb-469f-a165-70867728950e'
const code: Proof['code'] = { id: 'c1', title: 'Injection SQL', severity: 'high', tool: 'opengrep', path: 'app.js', start_line: 14 }
const proof: Proof = {
  level: 'proven', basis: 'route', route: { method: 'GET', path: '/search', file: 'app.js', line: 10 }, code,
  online: { ...code, id: 'o1', title: 'SQL Injection', tool: 'zap', path: 'search', start_line: null, endpoint: { method: 'GET', path: '/search', param: 'q', observed: true }, application: { id: 't1', name: 'portail' }, seen_at: '2026-12-25T10:00:00Z' },
}
const project = { project_id: P, project_name: 'Boutique', candidates: 3, proven: 1, probable: 0, blocker: null }
const VIEW: ProofOverview = {
  items: [{ project_id: P, project_name: 'Boutique', code, level: 'proven', proofs: [proof, { ...proof, basis: 'cve', online: { ...proof.online, id: 'o2', endpoint: null } }] }],
  truncated: true,
  projects: [project, { ...project, project_id: 'p2', project_name: 'Site', candidates: 1, proven: 0, probable: 2, blocker: 'passive-only' }, { ...project, project_id: 'p3', project_name: 'Interne', proven: 0, blocker: 'no-application' }],
}

beforeEach(() => {
  resetApi()
  route('GET', '/api/findings/summary', () => ({ projects: [{ project_id: P, project_name: 'Boutique' }] }))
  route('GET', '/api/proofs', () => VIEW)
})

describe('preuves croisées', () => {
  it('montre le défaut, où il est constaté, et ce qui manque ailleurs', async () => {
    await renderApp(`/findings/proofs?project_id=${P}`)
    expect(callsTo('GET', '/api/proofs')).toHaveLength(1)
    const item = screen.getByTestId('proof-c1')
    expect(item.textContent).toContain('app.js:14')
    expect(item.textContent).toContain('prouvé en ligne')
    expect(item.textContent).toContain('GET /search · champ q')
    expect([...item.querySelectorAll('a')].map(a => a.getAttribute('href'))).toEqual(['/findings?finding=c1', '/findings?finding=o1', '/findings?finding=o2'])
    expect(screen.getByText('Liste limitée aux 500 premiers liens.')).toBeTruthy()
    const text = screen.getByTestId('proofs-projects').textContent
    expect(text).toContain('3 défauts vérifiables en ligne · 1 prouvé')
    expect(text).toContain('1 défaut vérifiable en ligne · 2 probables')
    expect(text).toContain('lecture seule')
    expect(screen.getByTestId('proofs-project-p2').querySelector('a')?.getAttribute('href')).toBe('/applications')
    expect(screen.getByTestId('proofs-project-p3').querySelector('a')?.getAttribute('href')).toBe('/projects/p3')
    expect(screen.getByTestId(`proofs-project-${P}`).querySelector('a')).toBeNull()
  })
  it('sans lien, ne dit pas que tout va bien', async () => {
    route('GET', '/api/proofs', () => ({ items: [], truncated: false, projects: [] }))
    await renderApp('/findings/proofs')
    expect(screen.getByTestId('proofs-empty').textContent).toContain('Il faut un test actif')
    expect(screen.queryByTestId('proofs-projects')).toBeNull()
  })
  it('dit une erreur de lecture', async () => {
    route('GET', '/api/proofs', () => apiFail(500, 'E_INTERNAL'))
    await renderApp('/findings/proofs')
    expect(screen.queryByTestId('proofs-empty')).toBeNull()
    expect(screen.getByRole('alert')).toBeTruthy()
  })
})
