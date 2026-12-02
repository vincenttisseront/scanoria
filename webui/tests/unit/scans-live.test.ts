// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0.8 : relevé en direct du runner (progress.json, live.log) lu avec la même
// méfiance que result.json, et modules suggérés pour une catégorie non couverte.

import { mkdir, mkdtemp, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { beforeEach, describe, expect, it } from 'vitest'
import { MAX_LIVE_LOG_BYTES, readLiveLog, readLiveProgress } from '../../server/scans/live'
import { categoryModules } from '../../server/scans/gap-hints'

let root: string
let job: string
let dir: string
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'scanoria-live-'))
  job = randomUUID()
  dir = join(root, 'results', job)
  await mkdir(join(dir, 'opengrep'), { recursive: true })
})

describe('progress.json en direct', () => {
  it('phase, états, horaires, durée, résultats et code d’erreur ; champs douteux ignorés', async () => {
    await writeFile(join(dir, 'progress.json'), JSON.stringify({
      schema: 1, phase: 'modules', updated_at: '2026-12-02T14:00:05Z',
      modules: [
        { id: 'gitleaks', status: 'ok', outputs: { sarif: 'gitleaks/result.sarif' }, started_at: '2026-12-02T14:00:00Z', finished_at: '2026-12-02T14:00:04Z', duration_ms: 4000, results: 2 },
        { id: 'opengrep', status: 'running', outputs: {}, started_at: '2026-12-02T14:00:01Z', finished_at: null },
        { id: 'trivy', status: null, outputs: {} },
        { id: 'osv-scanner', status: 'error', outputs: {}, duration_ms: -5, results: 'x', error: { code: 'bad code', class: 'tool' }, started_at: 'hier' },
      ],
    }))
    const p = await readLiveProgress(root, job)
    expect(p).not.toBeNull()
    expect(p!.phase).toBe('modules')
    expect(p!.updated_at).toBe('2026-12-02T14:00:05Z')
    expect(p!.modules[0]).toMatchObject({ id: 'gitleaks', status: 'ok', duration_ms: 4000, results: 2 })
    expect(p!.modules[1]).toMatchObject({ id: 'opengrep', status: 'running', started_at: '2026-12-02T14:00:01Z' })
    expect(p!.modules[2]!.status).toBe('pending')
    const osv = p!.modules[3]!
    expect([osv.duration_ms, osv.results, osv.error, osv.started_at]).toEqual([undefined, undefined, undefined, null])
  })

  it('ancien format (V8 seul) : sans phase ni horaire', async () => {
    await writeFile(join(dir, 'progress.json'), JSON.stringify({ schema: 1, modules: [{ id: 'gitleaks', status: 'ok', outputs: {} }] }))
    expect(await readLiveProgress(root, job)).toEqual({ phase: null, updated_at: null, modules: [{ id: 'gitleaks', status: 'ok' }] })
  })

  it('absent, illisible, mauvais schéma, lien ou tâche invalide : null', async () => {
    expect(await readLiveProgress(root, job)).toBeNull()
    await writeFile(join(dir, 'progress.json'), '{')
    expect(await readLiveProgress(root, job)).toBeNull()
    await writeFile(join(dir, 'progress.json'), JSON.stringify({ schema: 2, modules: [] }))
    expect(await readLiveProgress(root, job)).toBeNull()
    expect(await readLiveProgress(root, '../etc')).toBeNull()
    const other = randomUUID()
    await mkdir(join(root, 'results', other))
    await writeFile(join(root, 'elsewhere.json'), JSON.stringify({ schema: 1, modules: [] }))
    await symlink(join(root, 'elsewhere.json'), join(root, 'results', other, 'progress.json'))
    expect(await readLiveProgress(root, other)).toBeNull()
  })
})

describe('journal en direct', () => {
  it('fin du journal relue, masquage commun repassé', async () => {
    await writeFile(join(dir, 'opengrep', 'live.log'), 'ligne\nAuthorization: Bearer abcdef0123456789\n')
    const text = await readLiveLog(root, job, 'opengrep')
    expect(text).toContain('ligne')
    expect(text).not.toContain('abcdef0123456789')
  })

  it('absent, trop gros, lien, module ou tâche invalide : null', async () => {
    expect(await readLiveLog(root, job, 'opengrep')).toBeNull()
    await writeFile(join(dir, 'opengrep', 'live.log'), 'x'.repeat(MAX_LIVE_LOG_BYTES + 1))
    expect(await readLiveLog(root, job, 'opengrep')).toBeNull()
    await mkdir(join(dir, 'trivy'))
    await writeFile(join(root, 'secret.txt'), 'secret')
    await symlink(join(root, 'secret.txt'), join(dir, 'trivy', 'live.log'))
    expect(await readLiveLog(root, job, 'trivy')).toBeNull()
    expect(await readLiveLog(root, job, '../x')).toBeNull()
    expect(await readLiveLog(root, 'pas-un-uuid', 'opengrep')).toBeNull()
  })
})

describe('modules suggérés pour une catégorie non couverte', () => {
  const image = `ghcr.io/exemple/x@sha256:${'a'.repeat(64)}`
  const catalogFile = async () => {
    const file = join(root, 'catalog-index.json')
    const scanner = (id: string, categories: string[], outputs: Record<string, unknown>, inputs: string[]) => ({
      id, version: '1.0.0', type: 'scanner', categories, image, outputs, scan: { inputs, command: ['x'], timeout_s: 600 },
    })
    await writeFile(file, JSON.stringify({
      modules: [
        scanner('checkov', ['iac'], { sarif: {} }, ['repo']),
        scanner('kics', ['iac'], { sarif: {} }, ['repo']),
        scanner('syft', ['sbom'], { cyclonedx: {} }, ['repo']),
        scanner('dtrack-upload', ['sbom'], { cyclonedx: {} }, ['repo', 'sbom']),
        scanner('git-fetch', ['system', 'iac'], { sarif: {} }, ['repo']),
        { id: 'dependency-track', version: '4.0.0', type: 'service', categories: ['sbom', 'sca', 'licenses'] },
        { id: 'trivy-db', version: '1.0.0', type: 'feed', categories: ['iac'] },
      ],
    }))
    return file
  }

  it('licences : producteur de SBOM et Dependency-Track ; IaC : scanners, jamais un module système ni une base', async () => {
    const file = await catalogFile()
    const scan = { coverage: { gaps: [
      { kind: 'profile-category', category: 'licenses', reason: 'no-module' },
      { kind: 'profile-category', category: 'iac', reason: 'no-module' },
      { kind: 'language-without-module', language: 'go' },
    ] } }
    expect(await categoryModules(scan, file)).toEqual({ licenses: ['dependency-track', 'syft'], iac: ['checkov', 'kics'] })
  })

  it('trous du plan quand la couverture est vide, rien à suggérer sans trou de catégorie', async () => {
    const file = await catalogFile()
    expect(await categoryModules({ coverage: null, plan: { gaps: [{ category: 'iac' }] } }, file)).toEqual({ iac: ['checkov', 'kics'] })
    expect(await categoryModules({ coverage: { gaps: [] } }, file)).toEqual({})
    expect(await categoryModules({ coverage: { gaps: [{ kind: 'profile-category', category: 'dast' }] } }, file)).toEqual({ dast: [] })
  })
})
