// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P3 (1.2.2) : chaînes toxiques C1–C6 (server/critical/chains.ts), sans base.

import { describe, expect, it } from 'vitest'
import { computeChains, MAX_CHAINS, type ChainFinding, type ChainInput } from '../../server/critical/chains'
import type { AttackPath } from '../../server/critical/paths'
import type { CriticalZone } from '#shared/critical'

const ZERO = { Z1: 0, Z2: 0, Z3: 0, Z4: 0, Z5: 0, Z6: 0, Z7: 0, Z8: 0 } as Record<CriticalZone, number>

const f = (over: Partial<ChainFinding>): ChainFinding => ({
  id: 'f1', tool: 'opengrep', rule_id: 'r', category: 'sast', severity: 'high', path: null,
  cwe: [], secret_type: null, epss: null, kev: null, owners: [], ...over,
})

function path(findingId: string, kind: 'sink' | 'dependency', over: Partial<AttackPath> = {}): AttackPath {
  return {
    finding_id: findingId, rank: 0, kind, chain: ['app.py', 'db.py'], target: kind === 'sink' ? 'db.py' : 'requests',
    entry: { method: 'POST', route: '/items', file: 'app.py', line: 4, framework: 'flask', auth: 'not-seen', others: 0 },
    ...over,
  }
}

const run = (over: Partial<ChainInput>) => computeChains({ findings: [], scores: [], paths: [], counts: ZERO, tree: [], ...over })

describe('chaînes toxiques', () => {
  it('C1 : déclencheur dangereux et secret ou injection dans le même workflow', () => {
    const wf = '.github/workflows/pr.yml'
    const out = run({
      findings: [
        f({ id: 'a', tool: 'zizmor', rule_id: 'zizmor/dangerous-triggers', category: 'ci', path: wf }),
        f({ id: 'b', tool: 'zizmor', rule_id: 'zizmor/template-injection', category: 'ci', path: `./${wf}` }),
        f({ id: 'c', tool: 'gitleaks', rule_id: 'generic-api-key', category: 'secrets', path: wf, secret_type: 'generic' }),
        f({ id: 'd', tool: 'zizmor', rule_id: 'zizmor/dangerous-triggers', category: 'ci', path: '.github/workflows/seul.yml' }),
      ],
    })
    expect(out.chains).toEqual([{ finding_id: 'a', chain: 'C1', evidence: { workflow: wf, related: ['secret', 'template-injection'] } }])
  })

  it('C1 et C6 : règles de poutine ramenées au vocabulaire commun (1.2.12, P5)', () => {
    const wf = '.gitlab-ci.yml'
    const out = run({
      findings: [
        f({ id: 'a', tool: 'poutine', rule_id: 'poutine/untrusted_checkout_exec', category: 'ci', path: wf }),
        f({ id: 'b', tool: 'poutine', rule_id: 'poutine/injection', category: 'ci', path: wf }),
        f({ id: 'c', tool: 'poutine', rule_id: 'poutine/pr_runs_on_self_hosted', category: 'ci', path: wf }),
      ],
    })
    expect(out.chains).toEqual([{ finding_id: 'a', chain: 'C1', evidence: { workflow: wf, related: ['template-injection'] } }])
  })

  it('C1 : une action non épinglée seule ne suffit pas', () => {
    const wf = '.github/workflows/pr.yml'
    const out = run({
      findings: [
        f({ id: 'a', tool: 'zizmor', rule_id: 'zizmor/dangerous-triggers', path: wf }),
        f({ id: 'b', tool: 'zizmor', rule_id: 'zizmor/unpinned-uses', path: wf }),
      ],
    })
    expect(out.chains).toEqual([])
  })

  it('C2 : dépendance KEV ou EPSS élevé sur un chemin depuis une route', () => {
    const out = run({
      findings: [
        f({ id: 'k', category: 'sca', kev: true }),
        f({ id: 'e', category: 'sca', epss: 0.4 }),
        f({ id: 'low', category: 'sca', epss: 0.01 }),
        f({ id: 'nopath', category: 'sca', kev: true }),
      ],
      paths: [path('k', 'dependency'), path('e', 'dependency', { rank: 1 }), path('e', 'dependency', { rank: 0, target: 'yaml' }), path('low', 'dependency')],
    })
    expect(out.chains.map(c => [c.finding_id, c.chain])).toEqual([['e', 'C2'], ['k', 'C2']])
    expect(out.chains.find(c => c.finding_id === 'e')!.evidence).toMatchObject({ route: 'POST /items', target: 'yaml', epss: 0.4, kev: false, auth: 'not-seen' })
  })

  it('C3 : injection SAST atteinte depuis une route, autres CWE ignorés', () => {
    const out = run({
      findings: [
        f({ id: 'sqli', cwe: ['CWE-89'] }),
        f({ id: 'xss', cwe: ['CWE-79'] }),
        f({ id: 'cmd', cwe: ['cwe-78', 'pas-un-cwe'] }),
        f({ id: 'iac', category: 'iac', cwe: ['CWE-89'] }),
      ],
      paths: [path('sqli', 'sink'), path('xss', 'sink'), path('cmd', 'sink'), path('iac', 'sink')],
    })
    expect(out.chains.map(c => [c.finding_id, c.chain, c.evidence.cwe])).toEqual([['cmd', 'C3', ['CWE-78']], ['sqli', 'C3', ['CWE-89']]])
  })

  it('C4 : secret de score 3 seulement', () => {
    const out = run({
      findings: [f({ id: 's3', secret_type: 'aws', category: 'secrets' }), f({ id: 's2', secret_type: 'aws', category: 'secrets' }), f({ id: 'x' })],
      scores: [{ finding_id: 's3', score: 3, zones: ['Z6'] }, { finding_id: 's2', score: 2, zones: ['Z3'] }, { finding_id: 'x', score: 3, zones: ['Z6'] }],
    })
    expect(out.chains).toEqual([{ finding_id: 's3', chain: 'C4', evidence: { zones: ['Z6'] } }])
  })

  it('C5 : zone Z2, Z6 ou Z7 sans propriétaire, seulement si le dépôt a un CODEOWNERS', () => {
    const findings = [
      f({ id: 'a', severity: 'medium' }),
      f({ id: 'b', severity: 'low' }),
      f({ id: 'c', severity: 'high', owners: ['@equipe'] }),
      f({ id: 'd', severity: 'critical' }),
    ]
    const scores = [
      { finding_id: 'a', score: 2 as const, zones: ['Z2', 'Z1'] as CriticalZone[] },
      { finding_id: 'b', score: 2 as const, zones: ['Z2'] as CriticalZone[] },
      { finding_id: 'c', score: 2 as const, zones: ['Z6'] as CriticalZone[] },
      { finding_id: 'd', score: 2 as const, zones: ['Z3'] as CriticalZone[] },
    ]
    const without = run({ findings, scores, tree: ['src/app.py'] })
    expect(without.chains).toEqual([])
    expect(without.coverage.codeowners).toBe(false)
    const withOwners = run({ findings, scores, tree: ['.github/CODEOWNERS'] })
    expect(withOwners.chains).toEqual([{ finding_id: 'a', chain: 'C5', evidence: { zones: ['Z2'] } }])
    expect(run({ findings, scores, tree: null }).chains).toEqual([])
  })

  it('C6 : agent présent (Z8) et workflow ouvert à une entrée externe', () => {
    const findings = [
      f({ id: 'w', tool: 'zizmor', rule_id: 'zizmor/excessive-permissions', path: '.github/workflows/agent.yml' }),
      f({ id: 'u', tool: 'zizmor', rule_id: 'zizmor/unpinned-uses', path: '.github/workflows/agent.yml' }),
    ]
    expect(run({ findings }).chains).toEqual([])
    const out = run({ findings, counts: { ...ZERO, Z8: 2 } })
    expect(out.chains).toEqual([{ finding_id: 'w', chain: 'C6', evidence: { workflow: '.github/workflows/agent.yml', rule: 'excessive-permissions', agents: 2 } }])
  })

  it('ordonne par chaîne puis résultat, borne le nombre et les textes de preuve', () => {
    const many = Array.from({ length: MAX_CHAINS + 5 }, (_, i) => f({ id: `s${String(i).padStart(5, '0')}`, secret_type: 't' }))
    const out = run({ findings: many, scores: many.map(x => ({ finding_id: x.id, score: 3 as const, zones: ['Z7'] as CriticalZone[] })) })
    expect(out.chains).toHaveLength(MAX_CHAINS)
    expect(out.coverage.truncated).toBe(true)
    expect(out.chains[0]!.finding_id).toBe('s00000')
    const long = run({ findings: [f({ id: 'q', cwe: ['CWE-22'] })], paths: [path('q', 'sink', { entry: { method: 'GET', route: `/${'x'.repeat(2000)}`, file: 'a.py', line: 1, framework: 'flask', auth: null, others: 0 } })] })
    expect(String(long.chains[0]!.evidence.route).length).toBe(400)
  })

  it('à la borne, les chaînes les plus exploitables restent', () => {
    const secrets = Array.from({ length: MAX_CHAINS - 1 }, (_, i) => f({ id: `z${String(i).padStart(5, '0')}`, secret_type: 't' }))
    const wf = '.github/workflows/a.yml'
    const findings = [...secrets, f({ id: 'a0', severity: 'high' }),
      f({ id: 'b0', tool: 'zizmor', rule_id: 'zizmor/dangerous-triggers', path: wf }), f({ id: 'b1', tool: 'zizmor', rule_id: 'zizmor/artipacked', path: wf })]
    const scores = [...secrets.map(x => ({ finding_id: x.id, score: 3 as const, zones: ['Z7'] as CriticalZone[] })), { finding_id: 'a0', score: 2 as const, zones: ['Z2'] as CriticalZone[] }]
    const out = run({ findings, scores, tree: ['CODEOWNERS'] })
    expect(out.coverage.truncated).toBe(true)
    expect(out.chains.some(c => c.chain === 'C1')).toBe(true)
    expect(out.chains.some(c => c.chain === 'C5')).toBe(false)
  })
})
