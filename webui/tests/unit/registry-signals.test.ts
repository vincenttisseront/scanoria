// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (W9) : signaux des registres. Nettoyage de la sortie du helper
// (clés connues, détails bornés, aucun caractère de contrôle), dépôt GitHub
// validé, raison de gate informative par défaut et bloquante seulement avec
// registry_signals_block pour les signaux de compromission ou de retrait,
// colonne « Registre » du commentaire de PR (H6).

import { randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { blockingKinds, cleanRepo, cleanSignals, signalKinds } from '#shared/registry'
import { GateRules, VerdictDetails } from '#shared/analysis'
import { computeVerdict, type GateComponent, type GateInput } from '../../server/gates/evaluate'
import { signalsFromOutput } from '../../server/sbom/dates'
import { buildSummary, type DependencyChange, type SummaryInput } from '../../server/forges/summary'
import { compareStrictness } from '../../server/profiles/locks'
import { responsibleRules } from '../../server/gates/simulate'

describe('signaux : nettoyage', () => {
  it('clés connues seulement, détails textuels courts', () => {
    const s = cleanSignals({
      yanked: { reason: 'cassée' },
      deprecated: { message: 'x'.repeat(301), replacement: 'autre' },
      inconnu: { reason: 'r' },
      archived: 'pas un objet',
      publisher_changed: { from: 'a\u0007', to: 'b', script: '<b>' },
    })
    expect(s).toEqual({ yanked: { reason: 'cassée' }, deprecated: { replacement: 'autre' }, publisher_changed: { to: 'b' } })
    expect(signalKinds(s)).toEqual(['yanked', 'deprecated', 'publisher_changed'])
    expect(blockingKinds(s)).toEqual(['yanked', 'publisher_changed'])
  })

  it('valeur absente ou hostile : null ; objet vide : aucun signal', () => {
    expect(cleanSignals(null)).toBeNull()
    expect(cleanSignals([])).toBeNull()
    expect(cleanSignals('yanked')).toBeNull()
    expect(cleanSignals({})).toEqual({})
    expect(signalKinds(null)).toEqual([])
  })

  it('dépôt GitHub en minuscules, jamais « . » ni « .. »', () => {
    expect(cleanRepo('github.com/exemple/outil.js')).toBe('github.com/exemple/outil.js')
    for (const v of ['github.com/exemple/..', 'github.com/exemple/.', 'github.com/Exemple/x', 'gitlab.com/exemple/x', 'github.com/exemple/x/y', 42, null]) {
      expect(cleanRepo(v)).toBeNull()
    }
  })

  it('sortie du helper : purl non répondus ignorés, dépôt validé', () => {
    const m = signalsFromOutput({
      signals: {
        'pkg:npm/a@1.0.0': { yanked: { reason: 'unpublished' }, repo: 'github.com/exemple/a' },
        'pkg:npm/b@1.0.0': {},
        'pkg:npm/c@1.0.0': null,
        'pas-un-purl': { yanked: {} },
        'pkg:npm/d@1.0.0': { archived: { source: 'github' }, repo: 'github.com/exemple/..' },
      },
    })
    expect([...m.keys()]).toEqual(['pkg:npm/a@1.0.0', 'pkg:npm/b@1.0.0', 'pkg:npm/d@1.0.0'])
    expect(m.get('pkg:npm/a@1.0.0')).toEqual({ signals: { yanked: { reason: 'unpublished' } }, repo: 'github.com/exemple/a' })
    expect(m.get('pkg:npm/b@1.0.0')).toEqual({ signals: {}, repo: null })
    expect(m.get('pkg:npm/d@1.0.0')!.repo).toBeNull()
    expect(signalsFromOutput(null).size).toBe(0)
    expect(signalsFromOutput({ signals: [] }).size).toBe(0)
  })
})

const NOW = '2026-12-13T10:00:00Z'
const comp = (p: Partial<GateComponent> = {}): GateComponent => ({ purl: `pkg:npm/x${randomUUID().slice(0, 8)}@1.0.0`, decision: 'allowed', published_at: '2025-01-01T00:00:00Z', ...p })

function run(p: Partial<GateInput> = {}, rules: Partial<GateRules> = {}) {
  const out = computeVerdict({
    gateId: randomUUID(), rules: GateRules.parse(rules), modules: [{ module_id: 'trivy', status: 'ok' }], findings: [], exceptions: [],
    coverage: null, today: '2026-12-13', evaluatedAt: NOW, trigger: 'release', ...p,
  })
  expect(VerdictDetails.safeParse(out).success).toBe(true)
  return out
}

describe('gate : signaux des registres (W9)', () => {
  it('règle fausse par défaut : informatif, même pour une release', () => {
    expect(GateRules.parse({}).registry_signals_block).toBe(false)
    const v = run({ components: [comp({ signals: ['yanked'] }), comp({ signals: ['deprecated'] }), comp()] })
    expect(v.verdict).toBe('passed')
    expect(v.reasons).toEqual([expect.objectContaining({ code: 'registry-signal', blocking: false, count: 2 })])
  })

  it('règle vraie : seuls les signaux de retrait ou de compromission bloquent', () => {
    const v = run({ components: [comp({ signals: ['yanked'] }), comp({ signals: ['publisher_changed', 'deprecated'] }), comp({ signals: ['archived'] })] }, { registry_signals_block: true })
    expect(v.verdict).toBe('failed')
    expect(v.reasons).toContainEqual(expect.objectContaining({ code: 'registry-signal', blocking: true, count: 2, actions: ['fix'] }))
    const soft = run({ components: [comp({ signals: ['deprecated'] }), comp({ signals: ['archived'] })] }, { registry_signals_block: true })
    expect(soft.verdict).toBe('passed')
    expect(soft.reasons).toEqual([expect.objectContaining({ code: 'registry-signal', blocking: false, count: 2 })])
  })

  it('aucun signal : aucune raison', () => {
    expect(run({ components: [comp(), comp({ signals: [] })] }, { registry_signals_block: true }).reasons).toEqual([])
  })

  it('verrou : vrai plus strict que faux ; simulateur : règle responsable', () => {
    expect(compareStrictness('registry_signals_block', true, false)).toBeLessThan(0)
    const d = (codes: string[]) => ({ rules: GateRules.parse({}), reasons: codes.map(code => ({ code, blocking: true })) }) as never
    expect(responsibleRules(d([]), d(['registry-signal']))).toEqual(['registry_signals_block'])
  })
})

describe('commentaire de PR (H6) : colonne Registre', () => {
  const base = (deps: SummaryInput['dependencies']): SummaryInput => ({
    locale: 'fr', phase: 'final', scanUrl: null, exceptionUrl: () => null, scanNumber: 1, profile: 'rapide', verdict: 'passed', details: null,
    earlyReasons: [], newFindings: [], totalNew: 0, dependencies: deps, quarantineDays: 7, aiVerdict: null,
  })
  const dep = (name: string, signals?: DependencyChange['signals']): DependencyChange =>
    ({ purl: `pkg:npm/${name}@1.0.0`, name, version: '1.0.0', licenses: ['MIT'], decision: 'allowed' as const, age_days: 100, install_script: false, ...(signals ? { signals } : {}) })

  it('absente sans signal, présente avec les libellés sinon', () => {
    expect(buildSummary(base({ added: [dep('sage')], removed: 0, baseKnown: true }))).not.toContain('Registre')
    const md = buildSummary(base({ added: [dep('retire', ['yanked', 'publisher_changed']), dep('sage')], removed: 0, baseKnown: true }))
    expect(md).toContain('| Registre |')
    expect(md).toContain('⚠️ retirée, nouvel éditeur')
    expect(md).toMatch(/\| sage \|.*\| — \|$/m)
    const en = buildSummary({ ...base({ added: [dep('retire', ['deprecated'])], removed: 0, baseKnown: true }), locale: 'en' })
    expect(en).toContain('| Registry |')
    expect(en).toContain('⚠️ deprecated')
  })
})
