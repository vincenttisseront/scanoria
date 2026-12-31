// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Modules proposés d'un projet : relus avec l'état actuel de l'appliance, pas
// avec celui du jour de la détection (un module installé depuis n'est plus
// « non installé », un module retiré n'est plus « installé »).

import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { loadConfig, setConfig } from '../../server/utils/config'
import { publicProjectLive, publicProjects, type ProjectRow } from '../../server/projects/service'
import type { Detection } from '../../server/projects/detect'

const DIGEST = `sha256:${'a'.repeat(64)}`

function catalogModule(id: string, categories: string[]) {
  return {
    id, name: id, version: '1.0.0', type: 'scanner', categories, license: { spdx: 'MIT', restrictions: 'none' },
    requires: { modules: [], feeds: [] }, conflicts: [], image: `ghcr.io/exemple/${id}@${DIGEST}`,
    outputs: { sarif: { path: '/out/r.sarif', version: '2.1.0' } },
    scan: { inputs: ['repo'], command: ['x'], timeout_s: 900, network: 'none' },
  }
}
const installed = (id: string) => ({
  id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: '2026-12-30T08:00:00Z',
  options: {}, testbed: null, route: null, last_error: null,
})

const DETECTION = {
  version: 1, analyzed_at: '2026-11-24T10:00:00Z', ref: 'main', commit: null, truncated: false, files: 3,
  languages: [], language_files: {}, package_managers: [], missing_lockfiles: [], containers: [],
  iac: { terraform: false, kubernetes: false, helm: false, ansible: false },
  ci: [{ kind: 'github-actions', path: '.github/workflows/ci.yml' }], shell_scripts: 0, models: ['modele.pkl'], license: null,
  categories: ['secrets', 'cicd'], profile: 'complet', pr_profile: 'rapide',
  modules: [
    { id: 'gitleaks', name: 'gitleaks', categories: ['secrets'], installed: true, enabled: true, reason: 'always' },
    { id: 'modelscan', name: 'modelscan', categories: ['sast'], installed: false, enabled: false, reason: 'models' },
  ],
  coverage_gaps: [],
} as unknown as Detection

const row = (detection: unknown) => ({ id: 'p1', credential_id: 'c1', detection }) as unknown as ProjectRow
const states = (p: { detection: unknown }) => (p.detection as Detection).modules.map(m => [m.id, m.installed])

describe('modules proposés relus avec l’état actuel', () => {
  let dir: string
  const index = () => join(dir, 'index.json')
  const state = () => join(dir, 'state.json')

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'scanoria-live-'))
    setConfig(loadConfig({ NUXT_CATALOG_INDEX_FILE: index(), NUXT_MODULES_STATE_FILE: state() }))
  })
  afterAll(async () => {
    await rm(dir, { recursive: true, force: true })
  })
  beforeEach(async () => {
    await writeFile(index(), JSON.stringify({
      schema: 1, version: 1, generated_at: '2026-12-30T00:00:00Z', packs: [],
      modules: [catalogModule('gitleaks', ['secrets']), catalogModule('modelscan', ['sast'])],
    }))
    await writeFile(state(), JSON.stringify({ version: 1, updated_at: '2026-12-30T08:00:00Z', operations: [], modules: [installed('modelscan')] }))
  })

  it('module installé ou retiré après la détection ; jamais l’identifiant du jeton', async () => {
    const p = await publicProjectLive(row(DETECTION))
    expect(states(p)).toEqual([['modelscan', true], ['gitleaks', false]])
    expect(p).toMatchObject({ has_credential: true })
    expect(p).not.toHaveProperty('credential_id')
  })

  it('état ou catalogue illisible : liste enregistrée gardée', async () => {
    const stored = [['gitleaks', true], ['modelscan', false]]
    await rm(state())
    expect(states(await publicProjectLive(row(DETECTION)))).toEqual(stored)
    await writeFile(state(), JSON.stringify({ modules: [installed('modelscan')] }))
    await rm(index())
    expect(states(await publicProjectLive(row(DETECTION)))).toEqual(stored)
  })

  it('sans détection, en erreur ou incomplète : rendue telle quelle', async () => {
    const error = { version: 1, analyzed_at: '2026-11-24T10:00:00Z', error: 'E_FORGE_AUTH' }
    const out = await publicProjects([row(null), row(error), row({ version: 1 })])
    expect(out.map(p => p.detection)).toEqual([null, error, { version: 1 }])
  })
})
