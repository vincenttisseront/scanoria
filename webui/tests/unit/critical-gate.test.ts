// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P3 (1.2.2) : règles du chemin critique dans le quality gate. Inactives par
// défaut (le verdict ne change pas), chaînes toxiques et criticité bloquantes
// une fois activées, couverture exigée = non concluant, sens des verrous (G8),
// rejeu d'un plan d'avant la 1.2.2 (G11).

import { randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  computeVerdict, criticalCoverageReason, criticalReasons, planKnowsCritical, planSastModules, rulesFromPlan,
  type GateFinding, type GateInput,
} from '../../server/gates/evaluate'
import { compareStrictness } from '../../server/profiles/locks'
import { mergeSuggestedRules } from '../../server/ai/tasks/gate'
import { loosenedRules } from '../../app/utils/gates'
import { GateRules, VerdictDetails } from '#shared/analysis'

const TODAY = '2026-12-12'
function gf(p: Partial<GateFinding> = {}): GateFinding {
  return {
    id: randomUUID(), tool: 'opengrep', rule_id: 'r', category: 'sast', severity: 'medium', path: 'app.py',
    vuln_ids: [], package_name: null, malicious: false, secret_type: null, status: 'new', status_until: null, is_new: true,
    ...p,
  }
}
function run(p: Partial<GateInput> = {}, rules: Record<string, unknown> = {}) {
  const v = computeVerdict({
    gateId: randomUUID(), rules: GateRules.parse(rules), modules: [{ module_id: 'opengrep', status: 'ok' }],
    findings: [], exceptions: [], coverage: null, today: TODAY, evaluatedAt: '2026-12-12T10:00:00Z', ...p,
  })
  expect(VerdictDetails.safeParse(v).success).toBe(true)
  return v
}

describe('P3 : défauts', () => {
  it('règles inactives par défaut : chaîne et criticité ne changent pas le verdict', () => {
    const rules = GateRules.parse({})
    expect(rules).toMatchObject({ critical_block_from: null, critical_chains_block: false, critical_coverage_required: false })
    const v = run({ findings: [gf({ chains: ['C3'], criticality: 3 })], critical: { applicable: true, computed: false, complete: false } })
    expect(v.verdict).toBe('passed')
    expect(v.reasons.map(r => r.code)).toEqual(['sast'])
  })
})

describe('P3 : chaînes toxiques', () => {
  it('critical_chains_block : un résultat moyen porteur d\'une chaîne bloque, compté une fois', () => {
    const f = gf({ chains: ['C3'], criticality: 2 })
    const other = gf({ severity: 'low' })
    const v = run({ findings: [f, other] }, { critical_chains_block: true })
    expect(v.verdict).toBe('failed')
    expect(v.reasons[0]).toMatchObject({ code: 'critical-chain', blocking: true, count: 1, finding_ids: [f.id], actions: ['fix', 'request-exception'] })
    expect(v.reasons.filter(r => r.code === 'sast').flatMap(r => r.finding_ids)).toEqual([other.id])
  })

  it('ancien code, tri humain et exception : non retenus ; malveillant laissé à H4', () => {
    const old = gf({ chains: ['C1'], is_new: false })
    const fp = gf({ chains: ['C1'], status: 'false-positive' })
    expect(run({ findings: [old, fp] }, { critical_chains_block: true }).verdict).toBe('passed')
    const ex = gf({ chains: ['C1'] })
    const v = run({ findings: [ex], exceptions: [{ id: randomUUID(), kind: 'finding', target: { finding_id: ex.id }, reason: 'motif', expires_on: '2026-12-31' }] }, { critical_chains_block: true })
    expect(v.verdict).toBe('passed')
    const mal = gf({ chains: ['C2'], malicious: true, category: 'sca' })
    const m = run({ findings: [mal] }, { critical_chains_block: true })
    expect(m.reasons.map(r => r.code)).toEqual(['malicious-package'])
  })

  it('un secret porteur de C4 reste compté contre max_secrets', () => {
    const s = gf({ category: 'secrets', secret_type: 'aws', chains: ['C4'], severity: 'high' })
    const v = run({ findings: [s] }, { critical_chains_block: true, max_secrets: 5 })
    expect(v.reasons.map(r => [r.code, r.blocking])).toEqual([['critical-chain', true], ['secret', false]])
  })
})

describe('P3 : criticité', () => {
  it('critical_block_from = medium : score ≥ 2 et gravité ≥ moyenne bloquent ; faible, indéterminé ou score 1 non', () => {
    const hit = gf({ criticality: 2, category: 'sca', severity: 'medium' })
    const low = gf({ criticality: 3, severity: 'low' })
    const unknown = gf({ criticality: null })
    const one = gf({ criticality: 1, category: 'iac' })
    const v = run({ findings: [hit, low, unknown, one] }, { critical_block_from: 'medium' })
    expect(v.verdict).toBe('failed')
    expect(v.reasons[0]).toMatchObject({ code: 'critical-score', count: 1, finding_ids: [hit.id] })
  })

  it('chaîne et score : la chaîne l\'emporte, le résultat n\'est pas listé deux fois', () => {
    const f = gf({ criticality: 3, chains: ['C3'], severity: 'high' })
    const g = gf({ criticality: 3, severity: 'critical' })
    const out = criticalReasons([f, g], GateRules.parse({ critical_block_from: 'high', critical_chains_block: true }))
    expect(out.reasons.map(r => [r.code, r.finding_ids])).toEqual([['critical-chain', [f.id]], ['critical-score', [g.id]]])
    expect(out.consumed).toEqual(new Set([f.id, g.id]))
  })
})

describe('P3 : couverture exigée', () => {
  const rules = GateRules.parse({ critical_coverage_required: true })
  it('analyse de code sans calcul complet : non concluant', () => {
    const v = run({ critical: { applicable: true, computed: false, complete: false } }, { critical_coverage_required: true })
    expect(v.verdict).toBe('inconclusive')
    expect(v.reasons[0]).toMatchObject({ code: 'critical-coverage', blocking: true, actions: ['rerun'] })
    expect(criticalCoverageReason({ critical: { applicable: true, computed: true, complete: false } } as GateInput, rules)?.code).toBe('critical-coverage')
  })
  it('zones Z1–Z4 sans aucun module SAST terminé : non concluant, installer un module', () => {
    const r = criticalCoverageReason({ critical: { applicable: true, computed: true, complete: true, sensitiveZones: 4, sastRan: false } } as GateInput, rules)
    expect(r).toMatchObject({ code: 'critical-coverage', count: 4, actions: ['install-module'] })
    expect(criticalCoverageReason({ critical: { applicable: true, computed: true, complete: true, sensitiveZones: 4, sastRan: true } } as GateInput, rules)).toBeNull()
    expect(criticalCoverageReason({ critical: { applicable: true, computed: true, complete: true, sensitiveZones: 0, sastRan: false } } as GateInput, rules)).toBeNull()
    expect(planSastModules({ modules: [{ id: 'opengrep', categories: ['sast'] }, { id: 'reach-index', categories: ['sast'], reason: 'companion' }, { id: 'gitleaks', categories: ['secrets'] }, null] })).toEqual(['opengrep'])
    expect(planSastModules(null)).toEqual([])
  })

  it('calcul complet, analyse sans code ou rejeu sans information : rien', () => {
    expect(criticalCoverageReason({ critical: { applicable: true, computed: true, complete: true } } as GateInput, rules)).toBeNull()
    expect(criticalCoverageReason({ critical: { applicable: false, computed: false, complete: false } } as GateInput, rules)).toBeNull()
    expect(criticalCoverageReason({} as GateInput, rules)).toBeNull()
    expect(criticalCoverageReason({ critical: { applicable: true, computed: false, complete: false } } as GateInput, GateRules.parse({}))).toBeNull()
  })
  it('un résultat bloquant donne « failed » même sans calcul', () => {
    const v = run({ findings: [gf({ severity: 'high' })], critical: { applicable: true, computed: false, complete: false } }, { critical_coverage_required: true })
    expect(v.verdict).toBe('failed')
  })
})

describe('P3 : plans, verrous et suggestions', () => {
  it('G11 : un plan d\'avant la 1.2.2 garde des règles inactives et n\'exige pas le calcul', () => {
    const plan = { gate: { rules: { new_code_only: true } } }
    expect(rulesFromPlan(plan)).toMatchObject({ critical_block_from: null, critical_chains_block: false, critical_coverage_required: false })
    expect(planKnowsCritical(plan)).toBe(false)
    expect(planKnowsCritical({ gate: { rules: GateRules.parse({}) } })).toBe(true)
    expect(planKnowsCritical(null)).toBe(false)
  })

  it('G8 : plus strict = seuil plus bas, chaînes et couverture à true', () => {
    expect(compareStrictness('critical_block_from', 'medium', 'high')).toBeLessThan(0)
    expect(compareStrictness('critical_block_from', null, 'critical')).toBeGreaterThan(0)
    expect(compareStrictness('critical_chains_block', true, false)).toBeLessThan(0)
    expect(compareStrictness('critical_coverage_required', false, true)).toBeGreaterThan(0)
  })

  it('assouplissements signalés à l\'enregistrement', () => {
    expect(loosenedRules({ critical_block_from: 'medium', critical_chains_block: true }, { critical_block_from: null, critical_chains_block: false }))
      .toEqual(['critical_block_from', 'critical_chains_block'])
    expect(loosenedRules({ critical_block_from: 'high' }, { critical_block_from: 'low' })).toEqual([])
  })

  it('I19 : règles critiques reprises si proposées, sinon celles du gate', () => {
    const base = { new_code_only: true, max_secrets: 0, vuln_block_from: 'high', sast_block_from: 'high', iac_block_from: 'high' } as const
    expect(mergeSuggestedRules({ critical_chains_block: true }, { ...base })).toMatchObject({ critical_chains_block: true, critical_block_from: null })
    expect(mergeSuggestedRules({}, { ...base, critical_block_from: 'medium', critical_chains_block: true })).toMatchObject({ critical_block_from: 'medium', critical_chains_block: true })
    expect(mergeSuggestedRules({ critical_block_from: 'low' }, { ...base, critical_block_from: 'none' })).toMatchObject({ critical_block_from: null })
  })

  describe('P3 : relecture', () => {
    it('F16 : la chaîne et la criticité d\'un doublon recoupé restent sur le représentant', () => {
      const key = 'a'.repeat(64)
      const best = gf({ severity: 'high', correlation_key: key })
      const twin = gf({ severity: 'medium', correlation_key: key, chains: ['C3'], criticality: 3 })
      const v = run({ findings: [best, twin] }, { critical_chains_block: true })
      expect(v.reasons[0]).toMatchObject({ code: 'critical-chain', count: 1 })
      const s = run({ findings: [gf({ severity: 'high', correlation_key: key }), gf({ severity: 'low', correlation_key: key, criticality: 2 })] }, { critical_block_from: 'high' })
      expect(s.reasons[0]).toMatchObject({ code: 'critical-score', count: 1 })
    })

    it('chaînes coupées à la borne : non concluant si elles sont exigées', () => {
      const c = { applicable: true, computed: true, complete: true, chainsTruncated: true }
      expect(criticalCoverageReason({ critical: c } as GateInput, GateRules.parse({ critical_chains_block: true }))?.code).toBe('critical-coverage')
      expect(criticalCoverageReason({ critical: c } as GateInput, GateRules.parse({}))).toBeNull()
    })

    it('module SAST prévu mais en échec : relancer plutôt qu\'installer', () => {
      const r = criticalCoverageReason({ critical: { applicable: true, computed: true, complete: true, sensitiveZones: 2, sastRan: false, sastPlanned: true } } as GateInput, GateRules.parse({ critical_coverage_required: true }))
      expect(r?.actions).toEqual(['rerun'])
    })
  })
})
