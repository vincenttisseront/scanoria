// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P3 (1.2.2) : chaînes toxiques d'une analyse (docs/CHEMIN-CRITIQUE.md § 3.3).
// Fonction pure, déterministe, SANS IA : elle combine des résultats déjà
// trouvés, leurs zones (P1) et leurs chemins d'attaque (P2). Une chaîne est
// rattachée au résultat qui la porte ; elle ne change ni sa gravité ni son
// score, et n'entre dans le verdict que si l'administrateur a activé la règle
// critical_chains_block du gate (inactive par défaut).
//
// C1 « PR externe vers secret » : déclencheur dangereux d'un workflow
//    (pull_request_target, workflow_run : zizmor dangerous-triggers, poutine
//    untrusted_checkout_exec) et, dans
//    le même fichier, un secret, une injection de gabarit, des droits trop
//    larges ou un artefact exposé.
// C2 « Entrée vers dépendance exploitée » : dépendance vulnérable KEV ou EPSS
//    ≥ 0,1, importée sur un chemin d'attaque depuis une route (P2).
// C3 « Injection exposée » : résultat SAST d'injection (CWE-22, 78, 89, 94,
//    95, 502, 611, 918) atteint depuis une route (P2).
// C4 « Secret de livraison » : secret de score 3 (trouvé en Z6 ou Z7).
// C5 « Zone critique sans revue » : résultat de gravité moyenne ou plus, en
//    Z2, Z6 ou Z7, sans propriétaire CODEOWNERS alors que le dépôt en a un.
// C6 « Agent armé » : le dépôt contient un agent ou un serveur MCP (Z8) et un
//    workflow lui ouvre une entrée externe (déclencheur dangereux, injection
//    de gabarit, droits trop larges).

import type { CriticalChain, CriticalZone } from '#shared/critical'
import { SEVERITY_RANK, type Severity } from '#shared/analysis'
import type { FindingScore } from './compute'
import type { AttackPath } from './paths'

/** Au plus autant de chaînes enregistrées par analyse. */
export const MAX_CHAINS = 5000
export const EPSS_CHAIN = 0.1
/** CWE d'injection retenus par C3. */
export const INJECTION_CWES = new Set([22, 78, 89, 94, 95, 502, 611, 918])
const CODEOWNERS_FILES = new Set(['CODEOWNERS', '.github/CODEOWNERS', 'docs/CODEOWNERS', '.gitlab/CODEOWNERS', '.gitea/CODEOWNERS', '.forgejo/CODEOWNERS'])
const REVIEW_ZONES: CriticalZone[] = ['Z2', 'Z6', 'Z7']
const KEEP_FIRST: CriticalChain[] = ['C4', 'C1', 'C2', 'C3', 'C6', 'C5']

export interface ChainFinding {
  id: string
  tool: string
  rule_id: string
  category: string
  severity: Severity
  path: string | null
  cwe: string[]
  secret_type: string | null
  epss: number | null
  kev: boolean | null
  owners: string[]
}

export interface ChainInput {
  findings: ChainFinding[]
  scores: FindingScore[]
  paths: AttackPath[]
  /** Fichiers par zone (P1). */
  counts: Record<CriticalZone, number>
  /** Liste des fichiers de l'arbre ; null si absente. */
  tree: string[] | null
}

export type ChainEvidence = Record<string, string | number | boolean | string[] | null>

export interface ChainRow {
  finding_id: string
  chain: CriticalChain
  evidence: ChainEvidence
}

export interface ChainCoverage {
  /** CODEOWNERS présent dans l'arbre (sinon C5 n'est pas évaluée). */
  codeowners: boolean
  truncated: boolean
}

const norm = (p: string) => p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
/** Nom court d'une règle d'outil : « zizmor/dangerous-triggers » → « dangerous-triggers ». */
const ruleName = (r: string) => r.slice(r.lastIndexOf('/') + 1).toLowerCase()
const isWorkflowTool = (f: ChainFinding) => f.tool === 'zizmor' || f.tool === 'poutine'
/**
 * 1.2.12 (P5) : règles de poutine ramenées au vocabulaire de zizmor, pour que
 * les chaînes C1 et C6 se forment aussi sur GitLab CI, Azure Pipelines ou
 * Tekton. untrusted_checkout_exec = déclencheur privilégié qui exécute le code
 * de la PR ; les autres règles gardent leur nom.
 */
const POUTINE_CONCEPT: Record<string, string> = {
  untrusted_checkout_exec: 'dangerous-triggers',
  injection: 'template-injection',
  default_permissions_on_risky_events: 'excessive-permissions',
  job_all_secrets: 'overprovisioned-secrets',
}
/** Règle d'un outil de workflow, dans le vocabulaire commun. */
const concept = (f: ChainFinding) => {
  const name = ruleName(f.rule_id)
  return f.tool === 'poutine' ? (POUTINE_CONCEPT[name] ?? name) : name
}
const WORKFLOW_RISKS = new Set(['template-injection', 'excessive-permissions', 'artipacked', 'secrets-inherit', 'overprovisioned-secrets', 'cache-poisoning'])
const AGENT_OPENERS = new Set(['dangerous-triggers', 'template-injection', 'excessive-permissions'])

function cweNumbers(cwe: string[]): number[] {
  return cwe.map(c => /^CWE-(\d{1,5})$/i.exec(c)?.[1]).filter((n): n is string => !!n).map(Number)
}

/** Texte de preuve borné (la ligne entière reste sous 4 Kio). */
const clip = (v: string) => v.slice(0, 400)

function route(p: AttackPath): string {
  return clip(`${p.entry.method} ${p.entry.route}`)
}

export function computeChains(input: ChainInput): { chains: ChainRow[], coverage: ChainCoverage } {
  const out: ChainRow[] = []
  const score = new Map(input.scores.map(s => [s.finding_id, s]))
  const firstPath = new Map<string, AttackPath>()
  for (const p of [...input.paths].sort((a, b) => a.rank - b.rank)) {
    if (!firstPath.has(p.finding_id)) firstPath.set(p.finding_id, p)
  }
  const findings = [...input.findings].sort((a, b) => a.id.localeCompare(b.id, 'en'))

  // Résultats de workflow par fichier (C1, C6).
  const byWorkflow = new Map<string, ChainFinding[]>()
  for (const f of findings) {
    if (!f.path) continue
    const p = norm(f.path)
    if (!isWorkflowTool(f) && !f.secret_type) continue
    byWorkflow.set(p, [...(byWorkflow.get(p) ?? []), f])
  }

  for (const f of findings) {
    const path = f.path ? norm(f.path) : null
    // C1
    if (isWorkflowTool(f) && concept(f) === 'dangerous-triggers' && path) {
      const related = (byWorkflow.get(path) ?? []).filter(o => o.id !== f.id
        && (o.secret_type || (isWorkflowTool(o) && WORKFLOW_RISKS.has(concept(o)))))
      if (related.length) {
        out.push({
          finding_id: f.id,
          chain: 'C1',
          evidence: { workflow: clip(path), related: [...new Set(related.map(o => (o.secret_type ? 'secret' : concept(o))))].sort((a, b) => a.localeCompare(b, 'en')).slice(0, 10) },
        })
      }
    }
    // C2
    const p = firstPath.get(f.id)
    if (p?.kind === 'dependency' && (f.kev || (typeof f.epss === 'number' && f.epss >= EPSS_CHAIN))) {
      out.push({ finding_id: f.id, chain: 'C2', evidence: { route: route(p), file: clip(p.entry.file), target: clip(p.target), kev: !!f.kev, epss: f.epss, auth: p.entry.auth } })
    }
    // C3
    if (p?.kind === 'sink' && f.category === 'sast') {
      const cwe = cweNumbers(f.cwe).filter(n => INJECTION_CWES.has(n))
      if (cwe.length) out.push({ finding_id: f.id, chain: 'C3', evidence: { route: route(p), file: clip(p.entry.file), cwe: cwe.map(n => `CWE-${n}`), auth: p.entry.auth } })
    }
    // C4
    const s = score.get(f.id)
    if (f.secret_type && s?.score === 3) out.push({ finding_id: f.id, chain: 'C4', evidence: { zones: s.zones } })
  }

  // C5
  const codeowners = !!input.tree?.some(t => CODEOWNERS_FILES.has(t))
  if (codeowners) {
    for (const f of findings) {
      const s = score.get(f.id)
      if (!s || SEVERITY_RANK[f.severity] < SEVERITY_RANK.medium || f.owners.length) continue
      const zones = s.zones.filter(z => REVIEW_ZONES.includes(z))
      if (zones.length) out.push({ finding_id: f.id, chain: 'C5', evidence: { zones } })
    }
  }

  // C6
  if ((input.counts.Z8 ?? 0) > 0) {
    for (const f of findings) {
      if (!isWorkflowTool(f) || !AGENT_OPENERS.has(concept(f)) || !f.path) continue
      out.push({ finding_id: f.id, chain: 'C6', evidence: { workflow: clip(norm(f.path)), rule: concept(f), agents: input.counts.Z8 } })
    }
  }

  // Au-delà de la borne, les chaînes les plus directement exploitables sont gardées d'abord
  // (secret de livraison, PR externe, dépendance exploitée, injection, agent, revue) ; la
  // troncature est signalée et rend non concluant un gate qui exige les chaînes.
  const order = (a: ChainRow, b: ChainRow) => KEEP_FIRST.indexOf(a.chain) - KEEP_FIRST.indexOf(b.chain) || a.finding_id.localeCompare(b.finding_id, 'en')
  const kept = [...out].sort(order).slice(0, MAX_CHAINS)
  kept.sort((a, b) => a.chain.localeCompare(b.chain, 'en') || a.finding_id.localeCompare(b.finding_id, 'en'))
  return { chains: kept, coverage: { codeowners, truncated: out.length > MAX_CHAINS } }
}
