// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Mises à jour des modules (§ 4.3) : changements calculés entre le module
// installé et la version du catalogue, risque, contrôle partagé avec la route
// de mise à jour, vue servie à la page « Mises à jour des modules ».

import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { beforeAll, describe, expect, it } from 'vitest'
import { readCatalogIndex, readDnsStatus, readModulesState, type CatalogIndex, type CatalogModule, type DnsStatus, type InstalledModule } from '../../server/utils/catalog'
import type { CatalogContext } from '../../server/utils/catalog-view'
import { expectedImage, pendingVariant } from '../../server/utils/catalog-view'
import { buildModuleUpdates, digestOf, moduleChanges, updatePlan, updateRisk, versionLevel } from '../../server/utils/module-updates'

const FIXTURES = fileURLToPath(new URL('../fixtures/', import.meta.url))
const D1 = `sha256:${'1'.repeat(64)}`
const D2 = `sha256:${'2'.repeat(64)}`

let index: CatalogIndex
let installed: InstalledModule[]
let dns: DnsStatus

beforeAll(async () => {
  index = (await readCatalogIndex(join(FIXTURES, 'catalog-index.json')))!
  installed = (await readModulesState(join(FIXTURES, 'modules-state.json'))).modules
  dns = (await readDnsStatus(join(FIXTURES, 'dns-status.json')))!
})

const machine = { cpu_count: 8, memory_mb: 32768, disks: [{ mount: '/', size_mb: 409600, avail_mb: 200000 }] }
const ctx = (patch: Partial<CatalogContext> = {}): CatalogContext => ({
  index, installed, machine, applianceVersion: '1.1.15', dns, operations: [], feeds: [], stateAvailable: true, ...patch,
})

const footprint = (patch: Partial<NonNullable<InstalledModule['footprint']>> = {}): NonNullable<InstalledModule['footprint']> => ({
  license: 'MIT', restrictions: 'none', resources: { min_ram_mb: 512, min_cpu: 1, disk_mb: 500 }, sysctl: {}, postgres: false,
  requires: [], feeds: [], hostname: null, ...patch,
})
const inst = (patch: Partial<InstalledModule> = {}): InstalledModule => ({
  id: 'outil', version: '1.2.3', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {},
  testbed: null, route: null, last_error: null, image_digest: D1, footprint: footprint(), ...patch,
} as InstalledModule)
const mod = (patch: Record<string, unknown> = {}): CatalogModule => ({
  id: 'outil', name: 'Outil', type: 'scanner', version: '1.3.0', categories: [], conflicts: [],
  license: { spdx: 'MIT', restrictions: 'none' }, resources: { min_ram_mb: 512, min_cpu: 1, disk_mb: 500 },
  image: `exemple.test/outil@${D2}`, ...patch,
} as CatalogModule)

describe('empreintes et niveaux de version', () => {
  it('lit l’empreinte d’une image épinglée seulement', () => {
    expect(digestOf(`exemple.test/x@${D1}`)).toBe(D1)
    expect(digestOf('exemple.test/x:1.0')).toBeNull()
    expect(digestOf(undefined)).toBeNull()
    expect(digestOf(null)).toBeNull()
  })

  it('classe une montée de version', () => {
    expect(versionLevel('1.2.3', '2.0.0')).toBe('major')
    expect(versionLevel('1.2.3', '1.3.0')).toBe('minor')
    expect(versionLevel('1.2.3', '1.2.4')).toBe('patch')
    expect(versionLevel('v0.66', 'v0.67')).toBe('minor')
    expect(versionLevel('2', '3')).toBe('other')
  })
})

describe('changements calculés', () => {
  it('version et image seulement quand rien d’autre ne change', () => {
    expect(moduleChanges(inst(), mod())).toEqual([
      { kind: 'version', from: '1.2.3', to: '1.3.0', level: 'minor' },
      { kind: 'image', from: D1, to: D2 },
    ])
  })

  it('licence, ressources, sysctl, PostgreSQL, dépendances, nom et données d’un service', () => {
    const from = inst({
      type: 'service',
      footprint: footprint({ sysctl: { 'vm.max_map_count': '262144', 'fs.file-max': '1' }, requires: ['a', 'b'], feeds: ['x'], hostname: 'outil' }),
    })
    const to = mod({
      type: 'service', version: '2.0.0', hostname: 'outil2',
      license: { spdx: 'Apache-2.0', restrictions: 'other' },
      resources: { min_ram_mb: 1024, min_cpu: 1, disk_mb: 400 },
      needs: { sysctl: { 'vm.max_map_count': 524288 }, postgres: true, feeds: ['y'] },
      requires: { modules: ['b', 'c'] },
    })
    const changes = moduleChanges(from, to)
    expect(changes).toEqual([
      { kind: 'version', from: '1.2.3', to: '2.0.0', level: 'major' },
      { kind: 'image', from: D1, to: D2 },
      { kind: 'license', from: 'MIT', to: 'Apache-2.0' },
      { kind: 'restrictions', from: 'none', to: 'other' },
      { kind: 'resources', key: 'min_ram_mb', from: 512, to: 1024 },
      { kind: 'resources', key: 'disk_mb', from: 500, to: 400 },
      { kind: 'sysctl', key: 'fs.file-max', from: '1', to: null },
      { kind: 'sysctl', key: 'vm.max_map_count', from: '262144', to: '524288' },
      { kind: 'postgres', from: false, to: true },
      { kind: 'requires', added: ['c'], removed: ['a'] },
      { kind: 'feeds', added: ['y'], removed: ['x'] },
      { kind: 'hostname', from: 'outil', to: 'outil2' },
      { kind: 'data' },
    ])
    const { risk, reasons } = updateRisk(changes, to)
    expect(risk).toBe('high')
    expect(reasons).toEqual(['major', 'license', 'resources', 'system', 'dependencies', 'hostname', 'data'])
  })

  it('sans empreinte publiée (installation antérieure) : comparaison partielle signalée, risque moyen', () => {
    const old = inst({ footprint: undefined, image_digest: undefined })
    const changes = moduleChanges(old, mod({ license: { spdx: 'GPL-3.0', restrictions: 'none' } }))
    expect(changes).toEqual([
      { kind: 'version', from: '1.2.3', to: '1.3.0', level: 'minor' },
      { kind: 'partial' },
    ])
    expect(updateRisk(changes, mod())).toEqual({ risk: 'medium', reasons: ['partial'] })
    expect(moduleChanges(inst({ type: 'service', footprint: undefined }), mod({ type: 'service' })).map(c => c.kind)).toEqual(['version', 'partial', 'data'])
    // Feed déclaratif : ni image installée ni image publiée.
    expect(moduleChanges(inst({ type: 'feed', image_digest: null }), mod({ type: 'feed', image: undefined }))).toEqual([
      { kind: 'version', from: '1.2.3', to: '1.3.0', level: 'minor' },
    ])
  })

  it('variante devenue compatible à la même version', () => {
    const variant = { feature: 'branches', image: `exemple.test/x@${D2}`, version: '1.3.1', base_version: '1.3.0' }
    const from = inst({ type: 'service', version: '1.3.0', options: { branches: true }, features: { branches: { active: false, version: null, code: 'unavailable', reason: 'x' } } })
    // Image d'origine identique à celle installée ; seule la variante change d'image.
    const to = mod({ type: 'service', image: `exemple.test/outil@${D1}`, service: { features: ['branches'], variants: [variant] } })
    const changes = moduleChanges(from, to)
    expect(changes).toEqual([
      { kind: 'variant', feature: 'branches', version: '1.3.1', from: D1, to: D2 },
      { kind: 'data', variant: true },
    ])
    // Même version de l'application : rien à migrer, risque moyen pour le changement d'image d'un service.
    expect(updateRisk(changes, to)).toEqual({ risk: 'medium', reasons: ['variant'] })
    // Fonction désactivée par l'option : aucune variante proposée.
    const off = inst({ type: 'service', version: '1.3.0', options: { branches: false }, features: { branches: { active: false, version: null, code: 'disabled', reason: 'x' } } })
    expect(moduleChanges(off, to).map(c => c.kind)).toEqual([])
    // Variante déjà active après la mise à jour : plus rien à proposer (pas de boucle).
    const done = inst({ type: 'service', version: '1.3.0', image_digest: D2, options: { branches: true }, features: { branches: { active: true, version: '1.3.1', code: null, reason: null } } })
    expect(pendingVariant(done, to)).toBeNull()
    expect(expectedImage(done, to)).toBe(`exemple.test/x@${D2}`)
    // Nouvelle version sans variante compatible : la fonction active serait retirée, risque élevé.
    const bump = mod({ type: 'service', version: '1.4.0', service: { features: ['branches'], variants: [variant] } })
    const lost = moduleChanges(done, bump)
    expect(lost).toContainEqual({ kind: 'feature_lost', feature: 'branches' })
    expect(updateRisk(lost, bump).reasons).toContain('featureLost')
    expect(updateRisk(lost, bump).risk).toBe('high')
  })
})

describe('risque', () => {
  it('faible par défaut, notes du catalogue et rupture annoncée prises en compte', () => {
    expect(updateRisk([], mod())).toEqual({ risk: 'low', reasons: [] })
    const notes = { risk: 'medium' as const, summary: { fr: 'x', en: 'x' }, breaking: false }
    expect(updateRisk([], mod({ upgrade: { notes } }))).toEqual({ risk: 'medium', reasons: ['notes'] })
    expect(updateRisk([{ kind: 'version', from: '1', to: '2', level: 'patch' }], mod({ upgrade: { notes: { ...notes, risk: 'low', breaking: true } } })))
      .toEqual({ risk: 'high', reasons: ['notes', 'breaking'] })
    // Ressources inconnues avant : comptées comme accrues ; une baisse ne compte pas.
    expect(updateRisk([{ kind: 'resources', key: 'min_cpu', from: null, to: 1 }], mod()).risk).toBe('medium')
    expect(updateRisk([{ kind: 'resources', key: 'min_cpu', from: 2, to: 1 }], mod()).risk).toBe('low')
    expect(updateRisk([{ kind: 'requires', added: [], removed: ['a'] }], mod()).risk).toBe('low')
  })
})

describe('contrôle et vue', () => {
  it('une dépendance absente bloque la mise à jour', () => {
    const target = mod({ id: 'gitleaks', version: '9.0.0', requires: { modules: ['osv-scanner'] } })
    const gl = installed.find(m => m.id === 'gitleaks')!
    const { blockers } = updatePlan(ctx({ index: { ...index, modules: [...index.modules.filter(m => m.id !== 'gitleaks'), target] } }), gl, target, ['gitleaks'])
    expect(blockers).toContainEqual({ code: 'E_DEPENDENCY', module: 'gitleaks', other: 'osv-scanner' })
  })

  it('vue : modules à mettre à jour d’abord, prêts, occupés, absents du catalogue', () => {
    const v = buildModuleUpdates(ctx({
      operations: [{ id: 'op', kind: 'update', module: 'ancien', step: 'pull', progress: 20, started_at: null, finished_at: null } as never],
      feeds: [{ id: 'trivy-db', updated_at: '2026-11-24T03:00:00Z', size_mb: 12, status: 'ok', error: null }],
    }))
    expect(v.index).toEqual({ available: true, version: 7, generated_at: '2026-11-23T06:00:00Z' })
    expect(v.count).toBe(2)
    const byId = Object.fromEntries(v.modules.map(m => [m.id, m]))
    expect(v.modules.slice(0, 2).map(m => m.id).sort((a, b) => a.localeCompare(b))).toEqual(['gitleaks', 'trivy'])
    expect(byId.gitleaks!.available?.version).toBe('8.28.0')
    expect(byId.gitleaks!.changes[0]).toEqual({ kind: 'version', from: '8.27.0', to: '8.28.0', level: 'minor' })
    // Installation de la fixture antérieure à la 1.1.15 : comparaison partielle.
    expect([byId.gitleaks!.risk, byId.gitleaks!.risk_reasons]).toEqual(['medium', ['partial']])
    expect(v.ready).toContain('gitleaks')
    // trivy est désactivé : mise à jour possible (le helper accepte healthy ou disabled).
    expect(byId.trivy!.blockers.filter(b => b.code === 'E_PRECONDITION')).toEqual([])
    expect(byId.ancien!.available).toBeNull()
    expect(byId.ancien!.in_catalog).toBe(false)
    expect(byId.ancien!.busy).toBe('update')
    expect(v.feeds).toEqual([{ id: 'trivy-db', updated_at: '2026-11-24T03:00:00Z', size_mb: 12, status: 'ok' }])
    expect(byId.gitleaks!.digest_drift).toBe(false)
  })

  it('même version, autre empreinte publiée : signalée, jamais proposée', () => {
    const osv = index.modules.find(m => m.id === 'osv-scanner')!
    const pinned = { ...osv, image: `exemple.test/osv@${D2}` }
    const mine = inst({ id: 'osv-scanner', version: osv.version, image_digest: D1 })
    const v = buildModuleUpdates(ctx({ index: { ...index, modules: [...index.modules.filter(m => m.id !== 'osv-scanner'), pinned] }, installed: [mine] }))
    expect(v.modules[0]).toMatchObject({ id: 'osv-scanner', available: null, digest_drift: true })
    const same = buildModuleUpdates(ctx({ index: { ...index, modules: [...index.modules.filter(m => m.id !== 'osv-scanner'), { ...pinned, image: `exemple.test/osv@${D1}` }] }, installed: [mine] }))
    expect(same.modules[0]!.digest_drift).toBe(false)
  })

  it('variante : affichée comme changement de variante, puis ni proposée ni signalée une fois active', () => {
    const osv = index.modules.find(m => m.id === 'osv-scanner')!
    const variant = { feature: 'branches', image: `exemple.test/osv-plus@${D2}`, version: `${osv.version.split('.').slice(0, 2).join('.')}.9`, base_version: osv.version }
    const svc = { ...osv, type: 'service', image: `exemple.test/osv@${D1}`, service: { features: ['branches'], variants: [variant] } } as never
    const idx = { ...index, modules: [...index.modules.filter(m => m.id !== 'osv-scanner'), svc] }
    const waiting = inst({ id: 'osv-scanner', type: 'service', version: osv.version, image_digest: D1, options: { branches: true }, features: { branches: { active: false, version: null, code: 'unavailable', reason: 'x' } } })
    const before = buildModuleUpdates(ctx({ index: idx, installed: [waiting] })).modules[0]!
    expect(before.available).toEqual({ version: osv.version, digest: D2, variant: { feature: 'branches', version: variant.version } })
    const active = inst({ id: 'osv-scanner', type: 'service', version: osv.version, image_digest: D2, options: { branches: true }, features: { branches: { active: true, version: variant.version, code: null, reason: null } } })
    const after = buildModuleUpdates(ctx({ index: idx, installed: [active] })).modules[0]!
    expect(after).toMatchObject({ available: null, digest_drift: false })
  })

  it('module dans un état instable : bloqué ; index absent', () => {
    const failing = installed.map(m => (m.id === 'gitleaks' ? { ...m, status: 'failed' as const } : m))
    const v = buildModuleUpdates(ctx({ installed: failing }))
    const gl = v.modules.find(m => m.id === 'gitleaks')!
    expect(gl.blockers).toContainEqual({ code: 'E_PRECONDITION', module: 'gitleaks', other: 'failed' })
    expect(v.ready).not.toContain('gitleaks')
    expect(updatePlan(ctx({ installed: failing }), failing.find(m => m.id === 'gitleaks')!, index.modules.find(m => m.id === 'gitleaks')!, ['gitleaks']).blockers)
      .toContainEqual({ code: 'E_PRECONDITION', module: 'gitleaks', other: 'failed' })
    const none = buildModuleUpdates(ctx({ index: null }))
    expect(none.index.available).toBe(false)
    expect(none.count).toBe(0)
    expect(none.modules.every(m => !m.in_catalog)).toBe(true)
  })

  it('politique automatique : gel bloquant, couverture par type, politique rendue', () => {
    const policy = {
      auto: 'scanners' as const, window: { days: ['sun' as const], start: '03:00', duration_minutes: 120 }, window_default: false,
      frozen: ['trivy'], last_run: null,
    }
    const v = buildModuleUpdates(ctx({ policy }))
    const byId = Object.fromEntries(v.modules.map(m => [m.id, m]))
    expect(v.policy).toEqual(policy)
    expect(byId.trivy!.frozen).toBe(true)
    expect(byId.trivy!.auto).toBe(false)
    expect(byId.trivy!.blockers).toContainEqual({ code: 'E_FROZEN', module: 'trivy', other: byId.trivy!.installed.version })
    expect(v.ready).not.toContain('trivy')
    expect(byId.gitleaks!.frozen).toBe(false)
    expect(byId.gitleaks!.auto).toBe(true)
    const svc = buildModuleUpdates(ctx({ policy, installed: [inst({ type: 'service' })] })).modules[0]!
    expect(svc.auto).toBe(false)
    expect(buildModuleUpdates(ctx({ policy: { ...policy, auto: 'all' }, installed: [inst({ type: 'service' })] })).modules[0]!.auto).toBe(true)
    expect(buildModuleUpdates(ctx({ policy: { ...policy, auto: 'off' } })).modules.every(m => m.auto === false)).toBe(true)
    // Sans politique publiée (helper antérieur) : rien n'est affirmé.
    const none = buildModuleUpdates(ctx())
    expect(none.policy).toBeNull()
    expect(none.modules.every(m => m.auto === null && !m.frozen)).toBe(true)
  })

  it('lit la politique publiée dans l’état des modules, et l’ignore si elle est invalide', async () => {
    const { mkdtemp, writeFile } = await import('node:fs/promises')
    const { tmpdir } = await import('node:os')
    const dir = await mkdtemp(join(tmpdir(), 'scanoria-mu-'))
    const good = {
      version: 1, updated_at: '2026-12-04T03:00:00Z', modules: [], operations: [],
      policy: {
        auto: 'all', window: { days: ['mon', 'tue'], start: '02:00', duration_minutes: 60 }, window_default: false, frozen: ['sonarqube'],
        last_run: { at: '2026-12-04T03:05:00Z', updated: [{ id: 'trivy', version: '0.60.0', reason: null }], failed: [], deferred: [{ id: 'sonarqube', version: '26.1.0', reason: 'frozen' }] },
      },
    }
    await writeFile(join(dir, 'good.json'), JSON.stringify(good))
    expect((await readModulesState(join(dir, 'good.json'))).policy).toEqual(good.policy)
    await writeFile(join(dir, 'bad.json'), JSON.stringify({ ...good, policy: { ...good.policy, auto: 'always' } }))
    const bad = await readModulesState(join(dir, 'bad.json'))
    expect(bad.available).toBe(true)
    expect(bad.policy).toBeNull()
  })
})
