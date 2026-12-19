// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Quality gate (ARCHITECTURE § 12.7, contrat 6) : evaluateGate(db, scanId) lit
// l'analyse, son plan, ses résultats et les exceptions actives, puis délègue à
// computeVerdict, fonction pure qui rend VerdictDetails :
// - H4 : un résultat malveillant bloque toujours, aucune exception possible ;
// - G13 : un module du plan absent, en erreur, en délai dépassé, à court de
//   mémoire, à sortie invalide ou inachevé rend le verdict non concluant, donc
//   bloquant, sauf exception datée de type « module » ;
// - secrets au-delà de max_secrets, vulnérabilités, SAST et IaC à partir des
//   seuils *_block_from ; nouveau code seulement si new_code_only ;
// - trou de couverture signalé, sans bloquer (0.3) ;
// - G16 (0.6) : base de vulnérabilités plus vieille que feed_max_age_days au
//   début de l'analyse = non concluant, sauf exception datée « module » ;
//   feed_max_age_days null = seulement signalé au-delà de 7 jours (§ 9).
// Les raisons sont ordonnées : malveillant, secrets, résultats bloquants du plus
// grave au moins grave, modules en échec, puis informations non bloquantes.
// L'IA (I9) ne fait que rédiger à partir de cette sortie : elle n'y entre jamais.

import type { z } from 'zod'
import type { Queryable } from '../utils/db'
import {
  ExceptionTargets, FEED_ALERT_DAYS, GateRules, SEVERITIES, SEVERITY_RANK, VerdictDetails,
  type ExceptionKind, type ScanModuleStatus, type Severity,
} from '#shared/analysis'
import { collapseCorrelated } from '../findings/correlation'
import { excludeUnconfirmedAi } from '../findings/ai-findings'
import { NVD_MODULE } from '../findings/nvd'
import { intelJoin, threatSql } from '../intel/lookup'
import { applyGateFloor, planGateFloor } from '../profiles/locks'
import { decideComponent, loadPolicy } from '../licenses/policy'
import { pullRequestBaseline } from './pr-baseline'
import { declassableInTests } from '#shared/test-paths'
import { BLOCKING_SIGNALS, cleanSignals, signalKinds, type RegistrySignal } from '#shared/registry'
import { WATCH_FEEDS_UNKNOWN } from '#shared/veille'

type Reason = z.infer<typeof VerdictDetails>['reasons'][number]
type Action = Reason['actions'][number]

/** Famille d'un résultat pour le gate. */
export type GateFamily = 'malicious' | 'secret' | 'vuln' | 'sast' | 'iac' | 'other'

export interface GateFinding {
  id: string
  tool: string
  rule_id: string
  category: string
  severity: Severity
  path: string | null
  vuln_ids: string[]
  package_name: string | null
  malicious: boolean
  secret_type: string | null
  /** Suivi F7 : un secret classé faux positif n'est plus compté. */
  secret_state?: string | null
  status: string
  status_until: string | null
  is_new: boolean
  /** H3 (0.5) : probabilité d'exploitation (EPSS), CVE du catalogue KEV. */
  epss?: number | null
  kev?: boolean | null
  /** F16 (0.5) : clé de recoupement ; un groupe compte une seule fois. */
  correlation_key?: string | null
  /** 0.7 (contrat 32) : origine (module, external, ai) et confirmation humaine d'un résultat IA. */
  origin?: string | null
  ai_confirmed_at?: string | null
  /** 1.2.2 (P3) : score de criticité dans l'analyse (0–3, null indéterminé) et chaînes toxiques portées. */
  criticality?: number | null
  chains?: string[] | null
  /** 1.3.0 (W15) : l'avis du résultat a été retiré de la base OSV (withdrawn). */
  withdrawn?: boolean | null
  /** 1.3.1 (W7, W14) : maturité d'exploitation 0–3 et indice de menace 0–100 (null : inconnus). */
  maturity?: number | null
  threat?: number | null
}

export interface GateModule {
  module_id: string
  status: ScanModuleStatus | string
  /** G16 (0.6) : bases lues par le module, [{id, version, updated_at}] (scan_modules.feeds). */
  feeds?: unknown
}

export interface GateException {
  id: string
  kind: ExceptionKind | string
  target: unknown
  reason: string
  expires_on: string
}

export interface GateInput {
  gateId: string
  rules: GateRules
  modules: GateModule[]
  /** Modules figés dans le plan (G11) : un module du plan sans ligne scan_modules est absent. */
  planModules?: string[]
  /**
   * 0.5 : modules d'appoint du plan (reason « companion », reach-index pour
   * I11) ; leur échec est signalé sans bloquer : ils ne produisent aucun
   * résultat et ne servent qu'à l'IA, dont l'indisponibilité ne rend jamais
   * un verdict non concluant (CLAUDE.md § 3.5).
   */
  companionModules?: string[]
  findings: GateFinding[]
  exceptions: GateException[]
  coverage?: unknown
  /** Date du jour (AAAA-MM-JJ), pour les exceptions et les acceptations datées. */
  today: string
  evaluatedAt: string
  /** F16 (0.5) : regrouper les résultats recoupés (faux pour le rejeu d'un plan d'avant la 0.5, G11). */
  correlate?: boolean
  /** 0.5 (B) : déclencheur de l'analyse ; la quarantaine (H5) ne bloque qu'une release. */
  trigger?: string
  /** 0.5 (B) : composants du SBOM de l'analyse, avec leur décision de licence (F8). */
  components?: GateComponent[]
  /**
   * G16 (0.6) : instant de référence de la fraîcheur, celui du début de
   * l'analyse figé dans le plan (plan.created_at) : un rejeu (G11) juge l'âge
   * des bases comme à l'époque. Absent : contrôle de fraîcheur non appliqué.
   */
  freshnessAt?: string
  /**
   * 1.2.2 (P3) : calcul du chemin critique de l'analyse. applicable = analyse
   * de code source (ni image, ni SBOM, ni re-corrélation, ni résultats
   * externes) ; complete = liste des fichiers de l'arbre fournie et non
   * tronquée ; sensitiveZones = fichiers en zone Z1–Z4 ; sastRan = un module
   * SAST du plan a fini sans erreur. Absent : règle critical_coverage_required
   * non appliquée.
   */
  critical?: { applicable: boolean, computed: boolean, complete: boolean, sensitiveZones?: number, sastRan?: boolean, sastPlanned?: boolean, chainsTruncated?: boolean }
  /**
   * 1.3.6 (W19, G16) : bases de veille installées à la fin de l'analyse,
   * [{id, updated_at, max_age_days}] (scans.watch_feeds) ; absent ou nul pour
   * une analyse d'avant la 1.3.6 : contrôle non appliqué.
   */
  watchFeeds?: unknown
}

/** Composant du SBOM vu par le gate (F8, H5). */
export interface GateComponent {
  purl: string
  decision: 'allowed' | 'review' | 'denied'
  /** Date de publication de la version (H5), ISO 8601 ; null si inconnue. */
  published_at: string | null
  /** 1.3.5 (W9) : signaux du registre (shared/registry.ts) ; absent ou vide si aucun. */
  signals?: RegistrySignal[]
}

const MAX_IDS = 50

const FAMILY_OF_CATEGORY: Record<string, GateFamily> = {
  secrets: 'secret',
  sca: 'vuln', container: 'vuln', sbom: 'vuln', dast: 'vuln',
  sast: 'sast', ci: 'sast',
  iac: 'iac',
}

export function familyOf(f: Pick<GateFinding, 'category' | 'malicious' | 'secret_type'>): GateFamily {
  if (f.malicious) return 'malicious'
  if (f.secret_type) return 'secret'
  return FAMILY_OF_CATEGORY[f.category] ?? 'other'
}

/** Glob simple : « ** » (avec ou sans « / » final) traverse les dossiers, « * » et « ? » restent dans un segment. */
export function globToRegExp(glob: string): RegExp {
  let re = ''
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!
    if (c === '*' && glob[i + 1] === '*') {
      i++
      if (glob[i + 1] === '/') {
        i++
        re += '(?:.*/)?'
      }
      else {
        re += '.*'
      }
    }
    else if (c === '*') {
      re += '[^/]*'
    }
    else if (c === '?') {
      re += '[^/]'
    }
    else {
      re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&')
    }
  }
  return new RegExp(`^${re}$`)
}

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
}

interface CompiledException {
  source: GateException
  kind: ExceptionKind
  matchFinding: (f: GateFinding) => boolean
  module: string | null
}

function compileException(e: GateException, today: string): CompiledException | null {
  if (e.expires_on < today) return null
  const kind = e.kind as ExceptionKind
  const schema = (ExceptionTargets as Record<string, z.ZodType>)[kind]
  if (!schema) return null
  const parsed = schema.safeParse(e.target)
  if (!parsed.success) return null
  const t = parsed.data as Record<string, string | undefined>
  const toolOk = (f: GateFinding) => !t.tool || t.tool === f.tool
  const base = { source: e, kind, module: null }
  switch (kind) {
    case 'path': {
      // Au plus 8 jokers : borne le retour arrière de l'expression (chemins ≤ 1024).
      if ((t.glob!.match(/[*?]/g) ?? []).length > 8) return null
      const re = globToRegExp(normalizePath(t.glob!))
      return { ...base, matchFinding: f => !!f.path && toolOk(f) && re.test(normalizePath(f.path)) }
    }
    case 'rule':
      return { ...base, matchFinding: f => f.rule_id === t.rule_id && toolOk(f) }
    case 'vuln': {
      const id = t.vuln_id!.toUpperCase()
      return {
        ...base,
        matchFinding: f => f.vuln_ids.some(v => v.toUpperCase() === id) && (!t.package || t.package === f.package_name),
      }
    }
    case 'finding':
      return { ...base, matchFinding: f => f.id === t.finding_id }
    case 'module':
      return { ...base, module: t.module_id!, matchFinding: () => false }
    default:
      return null
  }
}

/** Triés : un tri humain qui écarte le résultat (faux positif, accepté encore valide, corrigé). */
function triagedOut(f: GateFinding, today: string): boolean {
  if (f.status === 'false-positive' || f.status === 'fixed') return true
  if (f.secret_state === 'false-positive') return true
  return f.status === 'accepted' && !!f.status_until && f.status_until >= today
}

const MODULE_REASON: Record<string, { code: Reason['code'], actions: Action[] }> = {
  'missing': { code: 'module-missing', actions: ['install-module', 'request-exception'] },
  'invalid-output': { code: 'output-invalid', actions: ['rerun', 'request-exception'] },
  'error': { code: 'module-error', actions: ['rerun', 'request-exception'] },
  'timeout': { code: 'module-error', actions: ['rerun', 'request-exception'] },
  'oom': { code: 'module-error', actions: ['rerun', 'request-exception'] },
  'pending': { code: 'module-error', actions: ['rerun', 'request-exception'] },
  'running': { code: 'module-error', actions: ['rerun', 'request-exception'] },
}

/**
 * 0.6 (V6, contrat 23, chantier D) : un module « not-applicable » (aucun
 * fichier ne le concerne) a bien été décidé par le runner. Il n'est jamais
 * compté comme absent ni en échec (G13) ; la couverture le note (G15).
 */
export function applicableModules<M extends { status: string }>(modules: M[]): M[] {
  return modules.filter(m => m.status !== 'not-applicable')
}

function blocks(threshold: Severity | null, s: Severity): boolean {
  return threshold !== null && SEVERITY_RANK[s] >= SEVERITY_RANK[threshold]
}

function coverageGaps(coverage: unknown): number {
  if (!coverage || typeof coverage !== 'object') return 0
  const gaps = (coverage as { gaps?: unknown }).gaps
  return Array.isArray(gaps) ? gaps.length : 0
}

function reason(code: Reason['code'], blocking: boolean, items: GateFinding[], severity: Severity | null, actions: Action[]): Reason {
  return { code, blocking, count: items.length, severity, module: null, finding_ids: items.slice(0, MAX_IDS).map(f => f.id), actions }
}

/** Calcul du verdict, sans effet de bord ni accès à la base. */
export function computeVerdict(input: GateInput): VerdictDetails {
  const rules = GateRules.parse(input.rules)
  const exceptions = input.exceptions.map(e => compileException(e, input.today)).filter((e): e is CompiledException => !!e)
  const applied = new Map<string, GateException>()

  // 1. Résultats retenus : présents dans l'analyse, non écartés par un tri humain,
  //    nouveaux si new_code_only (sauf malveillants, toujours retenus : H4).
  //    0.7 (contrat 32) : les résultats IA non confirmés n'entrent jamais dans le verdict.
  const counted: GateFinding[] = []
  // 1.1.11 : analyse de code dans les tests, déclassée sauf count_test_paths ; comptée à part.
  const inTests: GateFinding[] = []
  // 1.3.0 (W15) : avis retiré par sa source (doublon, erreur) : le résultat n'est plus
  // compté, sans réanalyse, et le verdict le dit. Un paquet malveillant (H4) reste
  // bloquant sans exception possible, même retiré : la prochaine analyse tranche.
  const withdrawn: GateFinding[] = []
  // 1.3.3 (W3, W16) : une correspondance CPE du NVD (scanoria-nvd) reste une estimation :
  // signalée sans compter tant qu'une personne ne l'a pas confirmée.
  const cpeEstimates: GateFinding[] = []
  for (const f of excludeUnconfirmedAi(input.findings).kept) {
    if (f.withdrawn && !f.malicious) {
      if (!triagedOut(f, input.today)) withdrawn.push(f)
      continue
    }
    if (f.malicious) {
      counted.push(f)
      continue
    }
    if (triagedOut(f, input.today)) continue
    if (rules.new_code_only && !f.is_new) continue
    if (f.tool === NVD_MODULE && f.status !== 'confirmed') {
      cpeEstimates.push(f)
      continue
    }
    const ex = exceptions.find(e => e.matchFinding(f))
    if (ex) {
      applied.set(ex.source.id, ex.source)
      continue
    }
    if (!rules.count_test_paths && declassableInTests(f)) {
      inTests.push(f)
      continue
    }
    counted.push(f)
  }
  // F16 (0.5) : un même problème vu par plusieurs outils compte une seule fois,
  // à la gravité la plus haute du groupe. Un résultat seul est inchangé.
  if (input.correlate !== false) {
    const collapsed = collapseCorrelated(counted)
    counted.length = 0
    for (const f of collapsed) counted.push(f)
  }

  const counts = Object.fromEntries(SEVERITIES.map(s => [s, 0])) as Record<Severity, number>
  for (const f of counted) counts[f.severity]++

  const byFamily = new Map<GateFamily, GateFinding[]>()
  for (const f of counted) {
    const fam = familyOf(f)
    byFamily.set(fam, [...(byFamily.get(fam) ?? []), f])
  }
  const sortBySeverity = (list: GateFinding[]) => [...list].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])

  const blockingReasons: Reason[] = []
  const infoReasons: Reason[] = []

  // 2. H4 : paquets malveillants, jamais exceptables.
  const malicious = byFamily.get('malicious') ?? []
  if (malicious.length) {
    blockingReasons.push(reason('malicious-package', true, sortBySeverity(malicious), maxSeverity(malicious), ['fix']))
  }

  // 3. Secrets : au-delà de max_secrets.
  const secrets = byFamily.get('secret') ?? []
  if (secrets.length) {
    const blocking = secrets.length > rules.max_secrets
    ;(blocking ? blockingReasons : infoReasons).push(
      reason('secret', blocking, sortBySeverity(secrets), maxSeverity(secrets), blocking ? ['fix', 'request-exception'] : []),
    )
  }

  // 3 bis. H3 (0.5) : KEV puis EPSS, bloquants même sous vuln_block_from. Un
  //    résultat retenu ici ne figure plus dans les raisons par gravité.
  const intel = intelReasons(byFamily.get('vuln') ?? [], rules)
  blockingReasons.push(...intel.reasons)
  if (intel.consumed.size) byFamily.set('vuln', (byFamily.get('vuln') ?? []).filter(f => !intel.consumed.has(f.id)))

  // 3 ter. P3 (1.2.2) : chemin critique, règles inactives par défaut. Un résultat
  //    retenu ici ne figure plus dans les raisons par gravité (sauf les secrets,
  //    toujours comptés contre max_secrets).
  const crit = criticalReasons(counted, rules)
  blockingReasons.push(...crit.reasons)
  if (crit.consumed.size) {
    for (const fam of ['vuln', 'sast', 'iac', 'other'] as GateFamily[]) {
      const list = byFamily.get(fam)
      if (list) byFamily.set(fam, list.filter(f => !crit.consumed.has(f.id)))
    }
  }

  // 4. Vulnérabilités, SAST, IaC : une raison par famille et par gravité.
  const thresholds: [GateFamily, Reason['code'], Severity | null][] = [
    ['vuln', 'vuln', rules.vuln_block_from],
    ['sast', 'sast', rules.sast_block_from],
    ['iac', 'iac', rules.iac_block_from],
    ['other', 'other', null],
  ]
  const severityReasons: Reason[] = []
  for (const [family, code, threshold] of thresholds) {
    const list = byFamily.get(family) ?? []
    for (const s of SEVERITIES) {
      const items = list.filter(f => f.severity === s)
      if (!items.length) continue
      const blocking = blocks(threshold, s)
      severityReasons.push(reason(code, blocking, items, s, blocking ? ['fix', 'request-exception'] : []))
    }
  }
  const bySeverityDesc = (a: Reason, b: Reason) => SEVERITY_RANK[b.severity!] - SEVERITY_RANK[a.severity!]
  blockingReasons.push(...severityReasons.filter(r => r.blocking).sort(bySeverityDesc))
  infoReasons.push(...severityReasons.filter(r => !r.blocking).sort(bySeverityDesc))

  // 4 bis. F8 et H5 (0.5, chantier B) : licences et quarantaine des composants.
  const comp = componentReasons(input, rules)
  blockingReasons.push(...comp.blocking)
  infoReasons.push(...comp.info)

  // 5. G13 : modules du plan en échec ou absents.
  const moduleReasons: Reason[] = []
  if (input.modules.length === 0) {
    moduleReasons.push({ code: 'module-missing', blocking: true, count: 0, severity: null, module: null, finding_ids: [], actions: ['install-module'] })
  }
  const seen = new Set(input.modules.map(m => m.module_id))
  const absent = (input.planModules ?? []).filter(id => !seen.has(id)).map(id => ({ module_id: id, status: 'missing' }))
  for (const m of [...applicableModules(input.modules), ...absent].sort((a, b) => a.module_id.localeCompare(b.module_id))) {
    const r = MODULE_REASON[m.status]
    if (!r) continue
    if (input.companionModules?.includes(m.module_id)) {
      infoReasons.push({ code: r.code, blocking: false, count: 1, severity: null, module: m.module_id, finding_ids: [], actions: [] })
      continue
    }
    const ex = exceptions.find(e => e.module === m.module_id)
    if (ex) applied.set(ex.source.id, ex.source)
    moduleReasons.push({ code: r.code, blocking: !ex, count: 1, severity: null, module: m.module_id, finding_ids: [], actions: ex ? [] : r.actions })
  }

  // 5 bis. G16 (0.6) : fraîcheur des bases, bloc distinct et additif.
  const fresh = freshnessReasons(input, rules, exceptions)
  for (const id of fresh.applied) {
    const ex = exceptions.find(e => e.source.id === id)
    if (ex) applied.set(id, ex.source)
  }
  moduleReasons.push(...fresh.blocking)
  infoReasons.push(...fresh.info)

  // 5 bis bis. P3 (1.2.2) : chemin critique exigé (critical_coverage_required), non concluant sinon.
  const critCov = criticalCoverageReason(input, rules)
  if (critCov) moduleReasons.push(critCov)

  // 5 ter. 1.1.11 : résultats déclassés car dans les tests, signalés sans bloquer (réversible : count_test_paths).
  if (inTests.length) infoReasons.push(reason('test-paths', false, sortBySeverity(inTests), maxSeverity(inTests), []))
  if (withdrawn.length) infoReasons.push(reason('advisory-withdrawn', false, sortBySeverity(withdrawn), maxSeverity(withdrawn), []))
  if (cpeEstimates.length) infoReasons.push(reason('cpe-match', false, sortBySeverity(cpeEstimates), maxSeverity(cpeEstimates), []))

  // 6. G15 : trous de couverture, signalés sans bloquer.
  const gaps = coverageGaps(input.coverage)
  if (gaps > 0) infoReasons.push({ code: 'coverage-gap', blocking: false, count: gaps, severity: null, module: null, finding_ids: [], actions: ['install-module'] })

  // Un résultat bloquant donne « failed » même si un module a échoué : le
  // blocage est déjà certain ; les modules en échec restent listés à la suite.
  const findingBlock = blockingReasons.length > 0
  const moduleBlock = moduleReasons.some(r => r.blocking)
  const verdict = findingBlock ? 'failed' : moduleBlock ? 'inconclusive' : 'passed'

  return VerdictDetails.parse({
    verdict,
    gate_id: input.gateId,
    rules,
    evaluated_at: input.evaluatedAt,
    new_code_only: rules.new_code_only,
    counts,
    reasons: [
      ...blockingReasons,
      ...moduleReasons.filter(r => r.blocking),
      ...moduleReasons.filter(r => !r.blocking),
      ...infoReasons,
    ],
    exceptions_applied: [...applied.values()]
      .sort((a, b) => a.expires_on.localeCompare(b.expires_on) || a.id.localeCompare(b.id))
      .map(e => ({ id: e.id, reason: e.reason, expires_on: e.expires_on })),
  })
}

const DAY_MS = 86_400_000

interface FeedUse { module: string, feed: string, updatedAt: number | null, maxAgeDays?: number | null }

/**
 * 1.3.6 (W19, G16) : bases de veille lues par chaque règle de veille (D4, vides
 * par défaut). Maturité (MATURITY_SQL) : KEV, CVE V5 (SSVC), EUVD, alerte
 * CERT-FR, Exploit-DB, Metasploit, Nuclei ; indice de menace : les mêmes et EPSS.
 */
export const WATCH_RULE_FEEDS = {
  exploit_maturity_block_from: ['cert-fr', 'cvelist', 'euvd', 'exploitdb', 'kev', 'metasploit-meta', 'nuclei-cves'],
  threat_block_from: ['cert-fr', 'cvelist', 'epss', 'euvd', 'exploitdb', 'kev', 'metasploit-meta', 'nuclei-cves'],
} as const satisfies Partial<Record<keyof GateRules, readonly string[]>>

/** Bases de veille lues par les règles actives : aucune tant que les règles de veille sont vides. */
function watchFeedUses(input: GateInput, rules: GateRules): FeedUse[] {
  if (!Array.isArray(input.watchFeeds)) return []
  const read = new Set<string>()
  for (const [rule, feeds] of Object.entries(WATCH_RULE_FEEDS)) {
    const v = rules[rule as keyof typeof WATCH_RULE_FEEDS]
    if (v !== null && v !== undefined) feeds.forEach(f => read.add(f))
  }
  if (!read.size) return []
  if (input.watchFeeds.some(f => (f as { id?: unknown } | null)?.id === WATCH_FEEDS_UNKNOWN)) {
    return [...read].sort((a, b) => a.localeCompare(b)).map(id => ({ module: id, feed: id, updatedAt: null }))
  }
  const out: FeedUse[] = []
  for (const raw of input.watchFeeds) {
    const f = raw as { id?: unknown, updated_at?: unknown, max_age_days?: unknown } | null
    if (typeof f?.id !== 'string' || !read.has(f.id)) continue
    const t = typeof f.updated_at === 'string' ? Date.parse(f.updated_at) : Number.NaN
    const max = typeof f.max_age_days === 'number' && Number.isFinite(f.max_age_days) ? f.max_age_days : null
    out.push({ module: f.id, feed: f.id, updatedAt: Number.isFinite(t) ? t : null, maxAgeDays: max })
  }
  return out.sort((a, b) => a.module.localeCompare(b.module))
}

function feedUses(modules: GateModule[]): FeedUse[] {
  const out: FeedUse[] = []
  for (const m of modules) {
    if (!Array.isArray(m.feeds)) continue
    for (const raw of m.feeds) {
      const f = raw as { id?: unknown, updated_at?: unknown } | null
      if (typeof f?.id !== 'string') continue
      const t = typeof f.updated_at === 'string' ? Date.parse(f.updated_at) : Number.NaN
      out.push({ module: m.module_id, feed: f.id, updatedAt: Number.isFinite(t) ? t : null })
    }
  }
  return out.sort((a, b) => a.module.localeCompare(b.module) || a.feed.localeCompare(b.feed))
}

/**
 * G16 (0.6, contrat 20) : une raison « feed-stale » par module dont une base
 * dépasse l'âge permis à l'instant de référence (début de l'analyse). Seuil
 * feed_max_age_days : bloquante (verdict non concluant, comme G13), levée par
 * une exception datée « module » ; null : signalée au-delà de 7 jours, sans
 * bloquer. Une date de base illisible compte comme trop ancienne (échec par
 * défaut, G13). count = âge en jours de la base la plus ancienne du module.
 *
 * 1.3.6 (W19) : une base de veille lue par une règle de veille active compte
 * de même, sous son propre identifiant (module = id de la base, exception
 * « module » de ce nom) ; son seuil n'est jamais plus court que l'âge maximal
 * de son manifeste (une source publiée chaque semaine n'est pas tenue à 7 jours).
 */
export function freshnessReasons(input: GateInput, rules: GateRules, exceptions: CompiledException[] = []): { blocking: Reason[], info: Reason[], applied: string[] } {
  const blocking: Reason[] = []
  const info: Reason[] = []
  const applied: string[] = []
  const at = input.freshnessAt ? Date.parse(input.freshnessAt) : Number.NaN
  if (!Number.isFinite(at)) return { blocking, info, applied }
  const limitDays = rules.feed_max_age_days ?? FEED_ALERT_DAYS
  const enforced = rules.feed_max_age_days !== null
  const oldest = new Map<string, number>()
  // Un module « not-applicable » (V6) n'a jamais lu sa base : son âge ne compte pas.
  for (const u of [...feedUses(applicableModules(input.modules)), ...watchFeedUses(input, rules)]) {
    const ageDays = u.updatedAt === null ? Number.POSITIVE_INFINITY : (at - u.updatedAt) / DAY_MS
    if (ageDays <= Math.max(limitDays, u.maxAgeDays ?? 0)) continue
    oldest.set(u.module, Math.max(oldest.get(u.module) ?? 0, ageDays))
  }
  for (const [module, age] of oldest) {
    const count = Number.isFinite(age) ? Math.floor(age) : 0
    const ex = enforced ? exceptions.find(e => e.module === module) : undefined
    if (ex) applied.push(ex.source.id)
    const isBlocking = enforced && !ex
    const r: Reason = { code: 'feed-stale', blocking: isBlocking, count, severity: null, module, finding_ids: [], actions: isBlocking ? ['refresh-feed', 'request-exception'] : (ex ? [] : ['refresh-feed']) }
    ;(isBlocking ? blocking : info).push(r)
  }
  return { blocking, info, applied }
}

/**
 * P3 (1.2.2, docs/CHEMIN-CRITIQUE.md § 3.4) : résultats retenus bloqués par le
 * chemin critique, malveillants exclus (H4, déjà bloquants) :
 * - critical_chains_block : résultat porteur d'une chaîne toxique C1–C6 ;
 * - critical_block_from : résultat de criticité ≥ 2 et de gravité au moins
 *   égale au seuil (un score indéterminé ne compte pas : G15 le signale).
 */
export function criticalReasons(counted: GateFinding[], rules: GateRules): { reasons: Reason[], consumed: Set<string> } {
  const sorted = (list: GateFinding[]) => [...list].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
    || (b.criticality ?? 0) - (a.criticality ?? 0))
  const pool = counted.filter(f => !f.malicious)
  const chains = rules.critical_chains_block ? pool.filter(f => (f.chains?.length ?? 0) > 0) : []
  const from = rules.critical_block_from
  const score = from === null
    ? []
    : pool.filter(f => !chains.includes(f) && typeof f.criticality === 'number' && f.criticality >= 2 && blocks(from, f.severity))
  const reasons: Reason[] = []
  if (chains.length) reasons.push(reason('critical-chain', true, sorted(chains), maxSeverity(chains), ['fix', 'request-exception']))
  if (score.length) reasons.push(reason('critical-score', true, sorted(score), maxSeverity(score), ['fix', 'request-exception']))
  return { reasons, consumed: new Set([...chains, ...score].map(f => f.id)) }
}

/**
 * P3 (1.2.2) : critical_coverage_required. Analyse de code source sans calcul
 * complet du chemin critique (count 0, relancer), ou dont les zones Z1–Z4 ne
 * sont vues par aucun module SAST (count = fichiers en zone, installer un
 * module, ou relancer s'il a échoué) = non concluant (comme G13). Aussi, si
 * critical_chains_block est actif, des chaînes coupées à la borne du calcul.
 * Règle inactive, ou analyse sans code
 * source (image, SBOM, re-corrélation, plan d'avant la 1.2.2) : rien.
 */
export function criticalCoverageReason(input: GateInput, rules: GateRules): Reason | null {
  const c = input.critical
  if (!c?.applicable) return null
  const make = (count: number, actions: Action[]): Reason => ({ code: 'critical-coverage', blocking: true, count, severity: null, module: null, finding_ids: [], actions })
  // Chaînes exigées mais coupées à la borne : certaines n'ont pas pu être jugées.
  if (rules.critical_chains_block && c.chainsTruncated) return make(0, ['request-exception'])
  if (!rules.critical_coverage_required) return null
  if (!c.computed || !c.complete) return make(0, ['rerun'])
  if ((c.sensitiveZones ?? 0) > 0 && c.sastRan === false) return make(c.sensitiveZones!, c.sastPlanned ? ['rerun'] : ['install-module'])
  return null
}

/** G16 : instant de référence figé dans le plan (plan.created_at), sinon null. */
export function planFreshnessAt(plan: unknown): string | null {
  const at = (plan as { created_at?: unknown } | null)?.created_at
  return typeof at === 'string' && Number.isFinite(Date.parse(at)) ? at : null
}

/**
 * H3 (0.5, contrat 15) : vulnérabilités retenues (après tri, nouveau code et
 * exceptions datées) qui bloquent par leur exploitation, quelle que soit leur
 * gravité : CVE du catalogue KEV si kev_blocks, puis EPSS ≥ epss_block_from.
 * Les paquets malveillants (H4) sont traités avant, sans exception possible.
 */
export function intelReasons(vulns: GateFinding[], rules: GateRules): { reasons: Reason[], consumed: Set<string> } {
  const bySev = (list: GateFinding[]) => [...list].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
    || (b.threat ?? 0) - (a.threat ?? 0) || (b.epss ?? 0) - (a.epss ?? 0))
  const kev = rules.kev_blocks ? vulns.filter(f => f.kev) : []
  const taken = new Set(kev)
  const threshold = rules.epss_block_from
  const epss = threshold === null ? [] : vulns.filter(f => !taken.has(f) && typeof f.epss === 'number' && f.epss >= threshold)
  epss.forEach(f => taken.add(f))
  // 1.3.1 (W7, W14, D4) : règles vides par défaut ; une vulnérabilité déjà retenue
  // par KEV ou EPSS n'est comptée qu'une fois.
  const mat = rules.exploit_maturity_block_from ?? null
  const maturity = mat === null ? [] : vulns.filter(f => !taken.has(f) && typeof f.maturity === 'number' && f.maturity >= mat)
  maturity.forEach(f => taken.add(f))
  const thr = rules.threat_block_from ?? null
  const threat = thr === null ? [] : vulns.filter(f => !taken.has(f) && typeof f.threat === 'number' && f.threat >= thr)
  const reasons: Reason[] = []
  if (kev.length) reasons.push(reason('kev', true, bySev(kev), maxSeverity(kev), ['fix', 'request-exception']))
  if (epss.length) reasons.push(reason('epss', true, bySev(epss), maxSeverity(epss), ['fix', 'request-exception']))
  if (maturity.length) reasons.push(reason('exploit-maturity', true, bySev(maturity), maxSeverity(maturity), ['fix', 'request-exception']))
  if (threat.length) reasons.push(reason('threat', true, bySev(threat), maxSeverity(threat), ['fix', 'request-exception']))
  return { reasons, consumed: new Set([...taken, ...threat].map(f => f.id)) }
}

/**
 * F8 et H5 (contrat 15) : raisons tirées des composants du SBOM.
 * - licence « interdite » : bloquante si license_denied_blocks, sinon signalée ;
 * - licence « à revoir » : toujours informative ;
 * - version publiée depuis moins de quarantine_days (0 = désactivé) : bloquante
 *   pour une release, signalée sinon ; recalculée à chaque évaluation, donc
 *   levée d'elle-même à l'échéance. Une date inconnue ne compte pas (G15) ;
 * - 1.3.5 (W9) : composants signalés par leur registre, informatifs ; avec
 *   registry_signals_block, ceux qui ont un signal de BLOCKING_SIGNALS
 *   (retirée, quarantaine, éditeur changé, provenance perdue) bloquent.
 */
export function componentReasons(input: GateInput, rules: GateRules): { blocking: Reason[], info: Reason[] } {
  const blocking: Reason[] = []
  const info: Reason[] = []
  const list = input.components ?? []
  if (!list.length) return { blocking, info }
  const make = (code: Reason['code'], isBlocking: boolean, count: number, actions: Action[]): Reason =>
    ({ code, blocking: isBlocking, count, severity: null, module: null, finding_ids: [], actions })

  const denied = list.filter(c => c.decision === 'denied').length
  if (denied) (rules.license_denied_blocks ? blocking : info).push(make('license-denied', rules.license_denied_blocks, denied, rules.license_denied_blocks ? ['fix'] : []))
  const review = list.filter(c => c.decision === 'review').length
  if (review) info.push(make('license-review', false, review, []))

  if (rules.quarantine_days > 0) {
    const limit = Date.parse(input.evaluatedAt) - rules.quarantine_days * 86_400_000
    const recent = list.filter((c) => {
      const t = c.published_at ? Date.parse(c.published_at) : Number.NaN
      return Number.isFinite(t) && t > limit
    }).length
    if (recent) {
      const isBlocking = input.trigger === 'release'
      ;(isBlocking ? blocking : info).push(make('quarantine', isBlocking, recent, ['wait']))
    }
  }

  const flagged = list.filter(c => c.signals?.length)
  if (flagged.length) {
    const blockers = rules.registry_signals_block ? flagged.filter(c => c.signals!.some(k => BLOCKING_SIGNALS.includes(k))).length : 0
    if (blockers) blocking.push(make('registry-signal', true, blockers, ['fix']))
    else info.push(make('registry-signal', false, flagged.length, []))
  }
  return { blocking, info }
}

/** Composants du SBOM de l'analyse (ou de sa source pour une re-corrélation) et leur décision de licence. */
async function loadGateComponents(db: Queryable, scanId: string, sbomSource: string | null, projectId: string): Promise<GateComponent[]> {
  const r = await db.query<{ purl: string, licenses: string[], published_at: string | null, signals: unknown }>(
    `SELECT c.purl, c.licenses, to_char(c.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS published_at,
            (SELECT ps.signals FROM package_signals ps WHERE ps.purl = c.purl AND ps.signals <> '{}'::jsonb) AS signals
       FROM sbom_components c WHERE c.scan_id = $1 LIMIT 50000`, [sbomSource ?? scanId])
  if (!r.rows.length) return []
  const policy = await loadPolicy(db, projectId)
  return r.rows.map((c) => {
    const signals = signalKinds(cleanSignals(c.signals))
    return { purl: c.purl, decision: decideComponent(policy, c.licenses).decision, published_at: c.published_at, ...(signals.length ? { signals } : {}) }
  })
}

function maxSeverity(list: GateFinding[]): Severity {
  return list.reduce<Severity>((m, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[m] ? f.severity : m), 'info')
}

export class ScanNotFoundError extends Error {
  constructor() {
    super('scan not found')
  }
}

/** Règles figées dans le plan (G11) si présentes et valides, sinon celles du gate. */
/**
 * G11 : un plan figé avant la 0.5 ne connaît pas les règles F8, H3 et H5.
 * Rejoué, il garde le verdict de l'époque : ces règles y sont désactivées
 * au lieu de prendre les défauts actuels.
 */
const PRE_05_RULES = { license_denied_blocks: false, kev_blocks: false, epss_block_from: null, quarantine_days: 0 } as const
function isPre05(rules: unknown): rules is Record<string, unknown> {
  return typeof rules === 'object' && rules !== null && !Array.isArray(rules)
    && !Object.keys(PRE_05_RULES).some(k => k in rules)
}

/** G11 : plan figé avant la 0.5 (règles du gate sans aucune règle de la 0.5). */
export function planIsPre05(plan: unknown): boolean {
  const rules = (plan as { gate?: { rules?: unknown } } | null)?.gate?.rules
  return rules !== undefined && isPre05(rules)
}

/** G11 : règle de la 0.6 absente d'un plan plus ancien = désactivée au rejeu (G16 seulement signalé). */
const PRE_06_RULES = { feed_max_age_days: null } as const
/** G11 : plan d'avant la 1.1.11 = les tests comptaient dans le verdict ; rejoué, il le garde. */
const PRE_1111_RULES = { count_test_paths: true } as const

export function rulesFromPlan(plan: unknown): GateRules | null {
  const rules = (plan as { gate?: { rules?: unknown } } | null)?.gate?.rules
  if (rules === undefined) return null
  if (typeof rules !== 'object' || rules === null || Array.isArray(rules)) return null
  const pre06 = 'feed_max_age_days' in rules ? {} : PRE_06_RULES
  const pre1111 = 'count_test_paths' in rules ? {} : PRE_1111_RULES
  const parsed = GateRules.safeParse(isPre05(rules) ? { ...PRE_05_RULES, ...pre06, ...pre1111, ...rules } : { ...pre06, ...pre1111, ...rules })
  return parsed.success ? parsed.data : null
}

/** 1.2.2 (P3) : modules du plan qui couvrent la catégorie sast (hors modules d'appoint). */
export function planSastModules(plan: unknown): string[] {
  const list = (plan as { modules?: unknown } | null)?.modules
  if (!Array.isArray(list)) return []
  return list.flatMap((m) => {
    const o = m as { id?: unknown, categories?: unknown, reason?: unknown } | null
    return typeof o?.id === 'string' && o.reason !== 'companion' && Array.isArray(o.categories) && o.categories.includes('sast') ? [o.id] : []
  })
}

/** 1.2.2 (P3) : plan figé avec les règles du chemin critique (le calcul existait). */
export function planKnowsCritical(plan: unknown): boolean {
  const rules = (plan as { gate?: { rules?: unknown } } | null)?.gate?.rules
  return typeof rules === 'object' && rules !== null && 'critical_coverage_required' in rules
}

/** Identifiants des modules figés dans le plan : plan.modules[].id ou .module_id. */
export function planModuleIds(plan: unknown): string[] {
  const list = (plan as { modules?: unknown } | null)?.modules
  if (!Array.isArray(list)) return []
  const ids = list.map((m) => {
    const o = m as { id?: unknown, module_id?: unknown } | null
    return typeof o?.id === 'string' ? o.id : typeof o?.module_id === 'string' ? o.module_id : null
  })
  return [...new Set(ids.filter((id): id is string => !!id && /^[a-z0-9][a-z0-9-]{1,40}$/.test(id)))]
}

/** Modules d'appoint du plan (reason « companion », 0.5). */
export function planCompanionIds(plan: unknown): string[] {
  const list = (plan as { modules?: unknown } | null)?.modules
  if (!Array.isArray(list)) return []
  return list.flatMap((m) => {
    const o = m as { id?: unknown, reason?: unknown } | null
    return typeof o?.id === 'string' && o.reason === 'companion' ? [o.id] : []
  })
}

/**
 * Lecture de tout ce que juge le gate pour une analyse (G11) : plan, règles
 * figées, modules, résultats, exceptions, composants. Sans effet de bord.
 * - options absentes : exceptions en vigueur à `now` (évaluation du contrat 6) ;
 * - exceptionsAt (F9, rejeu du simulateur) : exceptions telles qu'elles
 *   étaient à cet instant : approuvées avant, ni révoquées ni échues alors.
 */
export interface GateLoadOptions {
  exceptionsAt?: Date
}

export interface LoadedGate {
  input: GateInput
  projectId: string
  plan: unknown
}

export async function loadGateInput(db: Queryable, scanId: string, now = new Date(), opts: GateLoadOptions = {}): Promise<LoadedGate> {
  const scan = await db.query<{ project_id: string, gate_id: string, plan: unknown, coverage: unknown, gate_rules: unknown, today: string, trigger: string, sbom_source: string | null, source_code: boolean, watch_feeds: unknown, critical_coverage: { tree_listed?: unknown, tree_truncated?: unknown, chains?: { truncated?: unknown } } | null, critical_computed: boolean, critical_sensitive: number }>(
    `SELECT s.project_id, s.gate_id, s.plan, s.coverage, g.rules AS gate_rules, s.trigger, s.sbom_source::text AS sbom_source, s.watch_feeds,
            to_char(($2::timestamptz AT TIME ZONE current_setting('TimeZone'))::date, 'YYYY-MM-DD') AS today,
            (p.source_kind IN ('git', 'archive') AND s.registry_image_id IS NULL AND s.sbom_source IS NULL
              AND s.external_source IS NULL AND s.trigger <> 'recorrelate') AS source_code,
            cr.coverage AS critical_coverage, cr.scan_id IS NOT NULL AS critical_computed,
            COALESCE((SELECT sum(CASE WHEN jsonb_typeof(cr.counts -> z) = 'number' THEN (cr.counts ->> z)::int ELSE 0 END)
                        FROM unnest(ARRAY['Z1', 'Z2', 'Z3', 'Z4']) AS z), 0)::int AS critical_sensitive
       FROM scans s JOIN gates g ON g.id = s.gate_id JOIN projects p ON p.id = s.project_id
       LEFT JOIN critical_runs cr ON cr.scan_id = s.id
      WHERE s.id = $1`,
    [scanId, now.toISOString()],
  )
  const row = scan.rows[0]
  if (!row) throw new ScanNotFoundError()
  // 0.7 (G8) : plancher des verrous figé dans le plan ; sans lui (plan d'avant la 0.7), règles inchangées (G11).
  const rules = applyGateFloor(rulesFromPlan(row.plan) ?? GateRules.parse(row.gate_rules), planGateFloor(row.plan))

  const exceptionsQuery = opts.exceptionsAt
    ? db.query<GateException>(
        `SELECT id, kind, target, reason, to_char(expires_on, 'YYYY-MM-DD') AS expires_on
           FROM exceptions
          WHERE project_id = $1 AND status = 'approved' AND decided_at <= $3::timestamptz
            AND (revoked_at IS NULL OR revoked_at > $3::timestamptz) AND expires_on >= $2::date`,
        [row.project_id, row.today, opts.exceptionsAt.toISOString()],
      )
    : db.query<GateException>(
        `SELECT id, kind, target, reason, to_char(expires_on, 'YYYY-MM-DD') AS expires_on
           FROM exceptions
          WHERE project_id = $1 AND status = 'approved' AND revoked_at IS NULL AND expires_on >= $2::date`,
        [row.project_id, row.today],
      )
  const [modules, findings, exceptions] = await Promise.all([
    db.query<GateModule>('SELECT module_id, status, feeds FROM scan_modules WHERE scan_id = $1', [scanId]),
    db.query<GateFinding>(
      `SELECT f.id, f.tool, f.rule_id, f.category, f.severity, f.path, f.vuln_ids,
              f.package->>'name' AS package_name, f.malicious, f.secret_type, f.secret_state, f.status,
              to_char(f.status_until, 'YYYY-MM-DD') AS status_until, sf.is_new,
              round(intel.epss::numeric, 6)::float8 AS epss, intel.kev, f.correlation_key,
              f.origin, f.ai_confirmed_at::text AS ai_confirmed_at,
              fc.score AS criticality,
              ARRAY(SELECT cc.chain FROM critical_chains cc WHERE cc.scan_id = sf.scan_id AND cc.finding_id = f.id ORDER BY cc.chain) AS chains,
              -- 1.3.0 (W15) : la règle du résultat est l'avis retiré lui-même (OSV-Scanner), jamais
              -- un alias : un GHSA retiré comme doublon laisse la CVE et son autre avis valables.
              EXISTS (SELECT 1 FROM advisories_withdrawn w WHERE w.advisory_id = f.rule_id) AS withdrawn,
              -- 1.3.1 (W7, W14) : maturité d'exploitation et indice de menace, avec le chemin
              -- critique (P1) calculé pour cette analyse.
              intel.maturity, CASE WHEN cardinality(f.vuln_ids) > 0 THEN ${threatSql('intel', 'fc.score')} END AS threat
         FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
         LEFT JOIN finding_criticality fc ON fc.scan_id = sf.scan_id AND fc.finding_id = f.id
         ${intelJoin('f')}
        WHERE sf.scan_id = $1`,
      [scanId],
    ),
    exceptionsQuery,
  ])

  // 0.7 (D, contrat 33) : une analyse de PR compare à la base de la PR (G18).
  const baseline = await pullRequestBaseline(db, scanId)

  const input: GateInput = {
    gateId: row.gate_id,
    rules,
    modules: modules.rows,
    planModules: planModuleIds(row.plan),
    companionModules: planCompanionIds(row.plan),
    findings: baseline ? findings.rows.map(f => ({ ...f, is_new: !baseline.has(f.id) })) : findings.rows,
    exceptions: exceptions.rows,
    coverage: row.coverage,
    correlate: !planIsPre05(row.plan),
    today: row.today,
    evaluatedAt: now.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    trigger: row.trigger,
    components: await loadGateComponents(db, scanId, row.sbom_source, row.project_id),
    freshnessAt: planFreshnessAt(row.plan) ?? now.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    critical: {
      // G11 : un plan d'avant la 1.2.2 ne connaît pas le calcul ; rejoué (F9), il n'est pas exigé.
      applicable: row.source_code && planKnowsCritical(row.plan),
      computed: row.critical_computed,
      complete: row.critical_coverage?.tree_listed === true && row.critical_coverage?.tree_truncated !== true,
      sensitiveZones: row.critical_sensitive,
      sastRan: planSastModules(row.plan).some(id => modules.rows.some(m => m.module_id === id && m.status === 'ok')),
      sastPlanned: planSastModules(row.plan).some(id => modules.rows.some(m => m.module_id === id && m.status !== 'not-applicable')),
      chainsTruncated: row.critical_coverage?.chains?.truncated === true,
    },
    watchFeeds: row.watch_feeds,
  }
  return { input, projectId: row.project_id, plan: row.plan }
}

/** Contrat 6 : évalue le quality gate d'une analyse (sans l'enregistrer : C le fait). */
export async function evaluateGate(db: Queryable, scanId: string, now = new Date()): Promise<VerdictDetails> {
  return computeVerdict((await loadGateInput(db, scanId, now)).input)
}
