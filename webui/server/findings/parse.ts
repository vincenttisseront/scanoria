// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Lecture des sorties de scanners : SARIF 2.1.0 et CycloneDX (vulnérabilités).
// Les documents sont hostiles : tailles bornées, chemins vérifiés, textes
// nettoyés et masqués (aucun secret), aucun HTML interprété (l'interface
// échappe tout). Fonctions pures, sans accès à la base.

import type { Endpoint } from '#shared/proofs'
import { accessConclusive, parseAccess, type OnlineAccess } from '#shared/online'
import { parseMeasuredCoverage, type MeasuredCoverage } from '#shared/code-coverage'
import type { FactKind } from '#shared/online-routes'
import { onlineFacts } from '../online/facts'
import { maskToken, redact } from './redact'
import { redactForFingerprint } from './redact-v1'
import {
  cleanText, ecosystemFromPath, extractCwe, extractVulnIds, fingerprintOf, fixedFromHelp,
  fixedFromGrypeHelp, inferCategory, isVulnId, normalizePath, packageFromMessage, parsePurl, primaryVulnId, SECRET_CWES, splitVersions,
  type PackageRef,
} from './normalize'
import { nativeKey } from './severity'

/** Même plafond que l'enveloppe des analyseurs de code (sast_run.py) ; 10 000 avant la 1.4.9. */
export const MAX_RESULTS = 20_000
export const MAX_SNIPPET = 2000

export interface ParsedFinding {
  fingerprint: string
  tool: string
  ruleId: string
  category: string
  nativeSeverity: string
  title: string
  message: string | null
  path: string | null
  startLine: number | null
  endLine: number | null
  snippet: string | null
  cwe: string[]
  vulnIds: string[]
  package: PackageRef | null
  malicious: boolean
  secretType: string | null
  /**
   * 1.1.11 : résultat trouvé dans l'historique Git seulement (le fichier n'existe
   * plus dans l'arbre analysé), marqué par le runner (« scanoria/historical »).
   */
  historical: boolean
  /** Commit où l'outil a vu le résultat (gitleaks en mode historique), s'il le donne. */
  originCommit: string | null
  /** Empreinte d'avant un changement de lecture (G19), pour reprendre le tri. */
  legacyFingerprint?: string
  /**
   * 1.1.25 : gravité plafonnée après la table G5. Un « secret » deviné par un
   * analyseur de code (mot « password » ou « token » près d'une valeur) est un
   * résultat SAST d'au plus « medium » : les modules de secrets (gitleaks, Trivy)
   * gardent seuls le pouvoir de bloquer pour un secret.
   */
  severityCap?: 'medium'
  /**
   * 1.4.9 : l'outil a vu le résultat mais le code l'écarte (« nosemgrep »,
   * « checkov:skip ») : result.suppressions, § 3.27.23 et 3.35 de SARIF 2.1.0.
   */
  suppressed?: boolean
  /** 1.4.19 : raison, notée par le runner d'après les sources, pour laquelle la règle ne s'applique pas ici. */
  notApplicable?: NotApplicable
  /** 1.6.1 (Q1) : chemin de la donnée, de l'entrée au puits (SARIF codeFlows). */
  dataFlow?: DataFlowStep[]
  /** 1.6.14 (Q10) : route touchée par un résultat dynamique, sans valeur ni paramètre d'URL. */
  endpoint?: Endpoint
}

export interface DataFlowStep {
  kind: 'source' | 'step' | 'call' | 'sink'
  path: string
  line: number
  snippet: string
  /** 1.6.5 (Q7) : fonctions que traverse la valeur à cette étape. */
  calls?: string[]
}
const MAX_FLOW_STEPS = 40

/** Premier chemin d'un résultat ; null s'il est absent, incomplet ou s'il cite un fichier hors du dépôt. */
function readDataFlow(codeFlows: unknown): DataFlowStep[] | null {
  const flow = arr(codeFlows)[0]
  const thread = isObj(flow) ? arr(flow.threadFlows)[0] : null
  const locations = isObj(thread) ? arr(thread.locations) : []
  if (locations.length < 2 || locations.length > MAX_FLOW_STEPS) return null
  const steps: DataFlowStep[] = []
  for (const [i, item] of locations.entries()) {
    const loc = isObj(item) && isObj(item.location) ? item.location : {}
    const phys = isObj(loc.physicalLocation) ? loc.physicalLocation : {}
    const region = isObj(phys.region) ? phys.region : {}
    const uri = isObj(phys.artifactLocation) ? str(phys.artifactLocation.uri) : undefined
    const path = uri === undefined ? null : normalizePath(uri)
    const at = line(region.startLine)
    if (!path || !at) return null
    const kind = i === 0 ? 'source' : i === locations.length - 1 ? 'sink' : isObj(item) && arr(item.kinds).includes('call') ? 'call' : 'step'
    const props = isObj(item) && isObj(item.properties) ? item.properties : {}
    const calls = arr(props.calls).filter((c): c is string => typeof c === 'string' && /^[\w$.:>-]{1,200}$/.test(c)).slice(0, 8)
    steps.push({ kind, path, line: at, snippet: text(region.snippet) ?? '', ...(calls.length ? { calls } : {}) })
  }
  return steps
}

/** Route d'un constat dynamique, écrite par les enveloppes DAST de l'appliance ; null si elle est absente ou mal formée. */
function readEndpoint(raw: unknown): Endpoint | null {
  if (!isObj(raw)) return null
  const path = str(raw.path)
  if (!path || !/^\/[^\s?#\p{Cc}]{0,1023}$/u.test(path)) return null
  const method = str(raw.method)
  const param = str(raw.param)
  return {
    method: method && /^[A-Z]{1,16}$/.test(method) ? method : null,
    path,
    param: param && /^[^\p{Cc}]{1,120}$/u.test(param) ? param : null,
    observed: raw.observed === true,
  }
}

/** Raisons de sourcecontext.REASONS (runner), dans le même ordre. */
export const NOT_APPLICABLE = ['loopback', 'reduced-capabilities', 'compose-overlay', 'public-web-port', 'docker-socket-proxy', 'constant-sql', 'tagged-base-image', 'project-sanitizer'] as const
export type NotApplicable = typeof NOT_APPLICABLE[number]

export interface ParseIssue {
  code: 'invalid-document' | 'path-outside' | 'truncated' | 'invalid-result' | 'tool-error' | 'target-blocked' | 'target-degraded' | 'target-unreachable' | 'target-login-failed'
  detail?: string
  /**
   * 1.1.12 : premier élément en cause (chemin refusé, résultat sans règle…),
   * nettoyé et masqué, pour dire précisément pourquoi la sortie est rejetée.
   */
  sample?: string
}

export interface ParseContext {
  /** Identifiant du module (findings.tool). */
  moduleId: string
  /** Catégories déclarées par le module (manifeste). */
  moduleCategories: string[]
  /**
   * Document produit hors de l'appliance (J6) : tout texte est masqué de façon agressive,
   * et une règle qui évoque un secret est traitée comme un secret (jamais sa valeur, § 6.3).
   */
  external?: boolean
}

/** Règle ou titre qui évoque un secret, pour un document externe sans étiquette « secrets ». */
const SECRET_HINT_RE = /secret|passw(?:or)?d|passwd|token|api[-_ ]?key|credential|private[-_ ]?key|access[-_ ]?key/i

export interface ParseOutput {
  findings: ParsedFinding[]
  issues: ParseIssue[]
  /** 1.6.1 (Q1) : suivi de la donnée entre fichiers incomplet, déclaré par l'enveloppe d'Opengrep. */
  interfile?: { state: 'partial' | 'failed', rules: string[] }
  /** 1.6.0 (T1) : accès à l'application testée, déclaré par un module DAST de l'appliance. */
  access?: OnlineAccess
  /** 1.6.6 (Q2) : règles chargées par langage et défauts témoins, mesurés par l'enveloppe. */
  codeCoverage?: MeasuredCoverage
  /** 1.6.9 : relevé d'un contrôle en ligne de l'appliance (routes, TLS…), revalidé. */
  facts?: { kind: FactKind, data: object }[]
}

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v)
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])
const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined)
const text = (v: unknown): string | undefined => (isObj(v) ? str(v.text) ?? str(v.markdown) : undefined)
const line = (v: unknown): number | null => (typeof v === 'number' && Number.isInteger(v) && v > 0 && v < 10_000_000 ? v : null)

const SEVERITY_TAG_RE = /^(critical|high|medium|low|unknown|info)$/i

/**
 * Ajoute un rang d'occurrence aux empreintes répétées (même règle, même fichier,
 * même contexte). Limite connue : insérer une occurrence identique au-dessus
 * renumérote les suivantes.
 */
function dedupe(findings: ParsedFinding[]): ParsedFinding[] {
  const seen = new Map<string, number>()
  const out: ParsedFinding[] = []
  const sorted = [...findings].sort((a, b) => (a.startLine ?? 0) - (b.startLine ?? 0))
  for (const f of sorted) {
    const n = seen.get(f.fingerprint) ?? 0
    seen.set(f.fingerprint, n + 1)
    if (n === 0) out.push(f)
    else out.push({ ...f, fingerprint: fingerprintOf({ tool: f.tool, ruleId: f.ruleId, path: f.path, context: `#${n}|${f.fingerprint}`, pkg: null, vulnId: null, partial: null }) })
  }
  return out
}

interface Draft {
  suppressed: boolean
  dataFlow?: DataFlowStep[] | null
  endpoint?: Endpoint | null
  notApplicable?: NotApplicable
  ruleId: string
  title: string
  message: string
  tags: string[]
  path: string | null
  startLine: number | null
  endLine: number | null
  snippet: string
  cweSources: unknown[]
  vulnIds: string[]
  pkg: PackageRef | null
  native: string
  partial: Record<string, unknown> | null
  secretHint: string | null
  historical: boolean
  originCommit: string | null
}

const COMMIT_RE = /^[0-9a-f]{7,40}$/i
// 1.1.25 : forme d'un identifiant de règle (« secrets:S6698 », « generic-api-key ») : jamais une valeur.
const RULE_ID_SHAPE_RE = /^[A-Za-z][A-Za-z0-9_.-]*(?::[A-Za-z][A-Za-z0-9_.-]*)?$/

function finish(ctx: ParseContext, d: Draft): ParsedFinding {
  const vulnId = primaryVulnId(d.vulnIds) ?? (d.pkg ? d.ruleId : null)
  const cwe = extractCwe(d.cweSources)
  const inferred = inferCategory({
    moduleCategories: ctx.moduleCategories,
    tags: d.tags,
    hasVuln: d.vulnIds.length > 0,
    hasPackage: !!d.pkg,
    cwe,
  })
  // Document externe (J6) : échec fermé, un identifiant codé en dur (CWE) ou une règle qui évoque un secret reste un secret.
  const secretTagged = d.tags.some(t => /^secrets?$/i.test(t))
  const category = ctx.external && !d.pkg && (secretTagged || SECRET_HINT_RE.test(`${d.ruleId} ${d.title}`) || cwe.some(c => SECRET_CWES.has(c))) ? 'secrets' : inferred
  const secret = category === 'secrets'
  // 1.1.11 : un identifiant codé en dur vu par un analyseur de code n'est plus un
  // secret (normalize.ts), mais il est masqué comme tel : son extrait peut citer
  // une vraie valeur, et son empreinte (G19) reste celle d'avant le reclassement.
  // 1.1.25 : de même pour une règle étiquetée « secret » d'un analyseur de code
  // (SonarQube secrets:S6698…), reclassée par inferCategory.
  const secretLike = secret || cwe.some(c => SECRET_CWES.has(c)) || secretTagged
  // Secrets : masquage agressif (toute chaîne aléatoire), jamais la valeur ;
  // l'extrait d'un secret n'est jamais gardé, seulement sa forme. Document externe : agressif partout.
  const mask = (s: string) => redact(s, { aggressive: secretLike || !!ctx.external })
  const snippet = !d.snippet ? '' : secretLike ? maskToken('snippet', d.snippet.length) : mask(d.snippet)
  // 1.1.25 : un titre qui n'est que l'identifiant de la règle (SonarQube : « secrets:S6698 »)
  // n'est jamais masqué : rule_id est gardé tel quel, et « secrets:S6698 » n'est pas une affectation.
  const title = (!d.title || d.title === d.ruleId) && RULE_ID_SHAPE_RE.test(d.ruleId) ? d.ruleId : mask(d.title || d.ruleId)
  const message = mask(d.message)
  const ruleId = cleanText(d.ruleId, 255) || 'unknown'
  // G19 : l'empreinte garde le masquage de la 0.3 (figé), jamais le masquage
  // élargi de l'affichage : un résultat déjà trié garde son identité.
  const fpContext = !d.snippet ? '' : secretLike ? snippet : redactForFingerprint(d.snippet)
  return {
    fingerprint: fingerprintOf({ tool: ctx.moduleId, ruleId, path: d.path, context: fpContext, pkg: d.pkg, vulnId, partial: d.partial }),
    // 1.1.5 : avant la lecture du paquet de Grype, son empreinte était celle d'un résultat sans paquet ;
    // l'ancienne clé permet de reprendre le tri déjà fait (ingest.ts, rekeyLegacy).
    ...(ctx.moduleId === 'grype' && d.pkg
      ? { legacyFingerprint: fingerprintOf({ tool: ctx.moduleId, ruleId, path: d.path, context: fpContext, pkg: null, vulnId: null, partial: d.partial }) }
      : {}),
    tool: ctx.moduleId,
    ruleId,
    category,
    nativeSeverity: d.native,
    title: cleanText(title, 500) || ruleId,
    message: message ? cleanText(message, 4000) : null,
    path: d.path,
    startLine: d.startLine,
    endLine: d.endLine ?? d.startLine,
    snippet: snippet ? cleanText(snippet, MAX_SNIPPET) : null,
    cwe,
    vulnIds: d.vulnIds,
    package: d.pkg,
    malicious: d.vulnIds.some(i => i.startsWith('MAL-')),
    secretType: secret ? cleanText(!d.secretHint && RULE_ID_SHAPE_RE.test(ruleId) ? ruleId : redact(d.secretHint ?? ruleId, { aggressive: true }), 64) : null,
    historical: d.historical,
    ...(d.suppressed && !ctx.external && !secret && !d.vulnIds.some(i => i.startsWith('MAL-')) ? { suppressed: true } : {}),
    // Jamais lu dans un document externe (J6) : seul le runner a vu les sources.
    ...(d.notApplicable && !ctx.external && !secret && !d.vulnIds.length ? { notApplicable: d.notApplicable } : {}),
    // Lignes d'autres fichiers : masquage agressif, une constante aléatoire peut y figurer.
    ...(d.dataFlow && !secretLike ? { dataFlow: d.dataFlow.map(s => ({ ...s, snippet: cleanText(redact(s.snippet, { aggressive: true }), 300) })) } : {}),
    ...(d.endpoint && !ctx.external && category === 'dast' ? { endpoint: { ...d.endpoint, path: redact(d.endpoint.path, { aggressive: true }), param: d.endpoint.param && redact(d.endpoint.param, { aggressive: true }) } } : {}),
    originCommit: d.originCommit,
    // Seulement l'étiquette « secret » : un CWE-798 d'Opengrep ou de Semgrep garde sa gravité (1.1.11).
    ...(secretTagged && !secret ? { severityCap: 'medium' as const } : {}),
  }
}

/**
 * Valeurs de result.kind qui ne décrivent pas un problème (SARIF 2.1.0 § 3.27.9),
 * écartées seulement pour les modules dont toute la sortie est un index (reach-index,
 * I11 ; surface-index, I22 ; secret-check, Q6) : pour les autres scanners, rien n'est écarté sans trace.
 */
const NOT_A_PROBLEM = new Set(['pass', 'notApplicable', 'informational'])
const INDEX_MODULES = new Set(['reach-index', 'surface-index', 'secret-check'])
/**
 * 1.1.12 : modules dont les chemins absolus sont relatifs à la racine analysée
 * (Grype : « /requirements.txt » pour un paquet de /src/requirements.txt, en
 * mode dir: comme en mode sbom:). Avant, chacun était refusé comme « hors du
 * dépôt » et toute la sortie de Grype finissait en invalid-output.
 */
const ROOT_RELATIVE_MODULES = new Set(['grype'])

/** Élément en cause d'une sortie rejetée : texte nettoyé, masqué et court. */
function sampleOf(v: unknown): string {
  const s = typeof v === 'string' ? v : v === undefined ? 'undefined' : JSON.stringify(v) ?? ''
  return cleanText(redact(s.slice(0, 400), { aggressive: true }).replace(/\s+/g, ' '), 120)
}

/**
 * Résultat écarté par une annotation du code : au moins une suppression, toutes
 * « inSource » et en vigueur (une suppression refusée ou à l'étude ne compte
 * pas ; « external » est une décision prise hors du code, jamais reprise).
 */
function suppressedInSource(v: unknown): boolean {
  const list = arr(v)
  return list.length > 0 && list.every(s => isObj(s) && s.kind === 'inSource' && (s.status === undefined || s.status === 'accepted'))
}

/** SARIF 2.1.0 → résultats. */
export function parseSarif(doc: unknown, ctx: ParseContext): ParseOutput {
  const issues: ParseIssue[] = []
  if (!isObj(doc) || !Array.isArray(doc.runs) || (doc.version !== undefined && doc.version !== '2.1.0')) {
    const why = !isObj(doc) ? 'not a JSON object' : !Array.isArray(doc.runs) ? 'runs is not an array' : `version ${sampleOf(doc.version)} is not 2.1.0`
    return { findings: [], issues: [{ code: 'invalid-document', detail: 'sarif', sample: why }] }
  }
  const rootRelative = ROOT_RELATIVE_MODULES.has(ctx.moduleId) && !ctx.external
  const drafts: Draft[] = []
  let outside = 0
  let invalid = 0
  let outsideSample: string | undefined
  let invalidSample: string | undefined
  let total = 0
  let declaredTruncated = false
  let failedRuns = 0
  let interfile: ParseOutput['interfile']
  let access: OnlineAccess | undefined
  let codeCoverage: MeasuredCoverage | null = null
  let facts: NonNullable<ParseOutput['facts']> = []
  for (const run of doc.runs.slice(0, 32)) {
    if (!isObj(run)) continue
    // Troncature déclarée par l'outil lui-même (run.properties.scanoria.truncated,
    // convertisseur SonarQube) : elle ne peut qu'ajouter un trou de couverture.
    const runProps = isObj(run.properties) && isObj(run.properties.scanoria) ? run.properties.scanoria : {}
    if (runProps.truncated === true) declaredTruncated = true
    if (!ctx.external && (runProps.interfile === 'partial' || runProps.interfile === 'failed')) {
      interfile = { state: runProps.interfile, rules: arr(runProps.interfile_late_rules).filter((r): r is string => typeof r === 'string' && /^[\w.-]{1,120}$/.test(r)).slice(0, 50) }
    }
    if (!ctx.external) codeCoverage = parseMeasuredCoverage(runProps.code_coverage) ?? codeCoverage
    // G13 : une exécution déclarée en échec (invocations[].executionSuccessful = false)
    // n'est jamais lue comme « aucun résultat » ; elle devient une lacune de couverture.
    // T1 : un test refusé ou arrêté porte sa propre raison, plus précise que « exécution en échec ».
    const reach = ctx.external ? null : parseAccess(runProps.access)
    if (reach) access = reach
    if (!ctx.external && isObj(runProps.online)) facts = [...facts, ...onlineFacts(ctx.moduleId, runProps.online)]
    if (reach && !accessConclusive(reach.state)) issues.push({ code: `target-${reach.state}` as ParseIssue['code'], ...(reach.reason ? { detail: reach.reason } : {}) })
    else if (arr(run.invocations).some(i => isObj(i) && i.executionSuccessful === false)) failedRuns++
    const tool = isObj(run.tool) ? run.tool : {}
    const driver = isObj(tool.driver) ? tool.driver : {}
    const rules: Obj[] = arr(driver.rules).filter(isObj)
    for (const ext of arr(tool.extensions).slice(0, 32)) {
      if (isObj(ext)) rules.push(...arr(ext.rules).filter(isObj))
    }
    const byId = new Map<string, Obj>()
    for (const r of rules) if (typeof r.id === 'string') byId.set(r.id, r)
    const bases = isObj(run.originalUriBaseIds) ? run.originalUriBaseIds : {}
    for (const res of arr(run.results)) {
      // Index reach-index (I11) : ses entrées « informational » ne sont pas des résultats.
      if (INDEX_MODULES.has(ctx.moduleId) && isObj(res) && typeof res.kind === 'string' && NOT_A_PROBLEM.has(res.kind)) continue
      total++
      if (drafts.length >= MAX_RESULTS) continue
      if (!isObj(res)) {
        invalid++
        invalidSample ??= 'result is not an object'
        continue
      }
      const ruleIndex = typeof res.ruleIndex === 'number' ? res.ruleIndex : isObj(res.rule) && typeof res.rule.index === 'number' ? res.rule.index : -1
      const ruleId = str(res.ruleId) ?? (isObj(res.rule) ? str(res.rule.id) : undefined) ?? str(rules[ruleIndex]?.id)
      if (!ruleId) {
        invalid++
        invalidSample ??= 'result without ruleId'
        continue
      }
      const rule = byId.get(ruleId) ?? (ruleIndex >= 0 ? rules[ruleIndex] : undefined) ?? {}
      const rprops = isObj(rule.properties) ? rule.properties : {}
      const props = isObj(res.properties) ? res.properties : {}
      const loc = isObj(arr(res.locations)[0]) ? arr(res.locations)[0] as Obj : {}
      const phys = isObj(loc.physicalLocation) ? loc.physicalLocation : {}
      const art = isObj(phys.artifactLocation) ? phys.artifactLocation : {}
      const baseId = str(art.uriBaseId)
      const base = baseId && isObj(bases[baseId]) ? str((bases[baseId] as Obj).uri) : undefined
      const path = str(art.uri) === undefined ? null : normalizePath(str(art.uri), base, { rootRelative })
      if (path === null && str(art.uri) !== undefined) {
        outside++
        outsideSample ??= sampleOf(art.uri)
        continue
      }
      const region = isObj(phys.region) ? phys.region : {}
      const ctxRegion = isObj(phys.contextRegion) ? phys.contextRegion : {}
      const snippet = text(region.snippet) ?? text(ctxRegion.snippet) ?? ''
      const tags = [...arr(rprops.tags), ...arr(props.tags)].filter((t): t is string => typeof t === 'string').slice(0, 50)
      const message = text(res.message) ?? text(rule.fullDescription) ?? ''
      // Identifiants d'avis : règle, alias déclarés ; le message seulement pour une règle d'avis
      // (le message d'un autre outil peut citer un nom de fichier choisi par le dépôt analysé).
      const idSources: unknown[] = [ruleId, rule.id, rule.deprecatedIds, rprops.aliases, props.aliases, props.vulnerabilityId]
      const advisoryRule = isVulnId(ruleId)
      if (advisoryRule) idSources.push(message)
      const vulnIds = extractVulnIds(idSources)
      let pkg = parsePurl(props.purl) ?? parsePurl(rprops.purl) ?? (advisoryRule || vulnIds.length ? packageFromMessage(message) : null)
      if (pkg) {
        pkg = { ...pkg, ecosystem: pkg.ecosystem ?? ecosystemFromPath(path) }
        if (!pkg.fixed.length) {
          const help = isObj(rule.help) ? str(rule.help.markdown) ?? str(rule.help.text) ?? '' : ''
          pkg.fixed = fixedFromHelp(help, pkg.name)
          if (!pkg.fixed.length && isObj(rule.help)) pkg.fixed = fixedFromGrypeHelp(str(rule.help.text) ?? '')
          if (!pkg.fixed.length) pkg.fixed = splitVersions(str(props.fixedVersion) ?? str(props.fixed_version))
        }
      }
      const label = str(props.severity) ?? str(rprops.severity) ?? str(rprops['problem.severity'])
        ?? tags.find(t => SEVERITY_TAG_RE.test(t))
      const level = str(res.level) ?? (isObj(rule.defaultConfiguration) ? str(rule.defaultConfiguration.level) : undefined)
      const pf = isObj(res.partialFingerprints) ? res.partialFingerprints : null
      drafts.push({
        suppressed: suppressedInSource(res.suppressions),
        dataFlow: readDataFlow(res.codeFlows),
        endpoint: readEndpoint(props['scanoria/endpoint']),
        notApplicable: NOT_APPLICABLE.find(r => r === props['scanoria/not-applicable']),
        ruleId,
        title: text(rule.shortDescription) ?? str(rule.name) ?? ruleId,
        message,
        tags,
        path,
        startLine: line(region.startLine),
        endLine: line(region.endLine),
        snippet,
        cweSources: [tags, rprops.cwe, props.cwe, rprops.cwes, arr(rule.relationships).map(r => (isObj(r) && isObj(r.target) ? r.target.id : null))],
        vulnIds,
        pkg,
        native: nativeKey({ label, score: props['security-severity'] ?? rprops['security-severity'], level }),
        partial: pf,
        secretHint: str(props.secretType) ?? str(rprops.secretType) ?? null,
        historical: props['scanoria/historical'] === true,
        originCommit: pf && COMMIT_RE.test(str(pf.commitSha) ?? '') ? (pf.commitSha as string).toLowerCase() : null,
      })
    }
  }
  if (total > MAX_RESULTS) issues.push({ code: 'truncated', detail: `${total}` })
  else if (declaredTruncated) issues.push({ code: 'truncated', detail: 'declared' })
  if (outside) issues.push({ code: 'path-outside', detail: `${outside}`, ...(outsideSample ? { sample: outsideSample } : {}) })
  if (invalid) issues.push({ code: 'invalid-result', detail: `${invalid}`, ...(invalidSample ? { sample: invalidSample } : {}) })
  if (failedRuns) issues.push({ code: 'tool-error', detail: `${failedRuns}` })
  return { findings: dedupe(drafts.map(d => finish(ctx, d))), issues, ...(interfile ? { interfile } : {}), ...(access ? { access } : {}), ...(codeCoverage ? { codeCoverage } : {}), ...(facts.length ? { facts } : {}) }
}

/** CycloneDX (1.4 à 1.6) : seules les vulnérabilités deviennent des résultats. */
export function parseCycloneDx(doc: unknown, ctx: ParseContext): ParseOutput {
  if (!isObj(doc) || doc.bomFormat !== 'CycloneDX') {
    return { findings: [], issues: [{ code: 'invalid-document', detail: 'cyclonedx', sample: isObj(doc) ? `bomFormat ${sampleOf(doc.bomFormat)} is not CycloneDX` : 'not a JSON object' }] }
  }
  const issues: ParseIssue[] = []
  const components = new Map<string, Obj>()
  const visit = (list: unknown, depth: number) => {
    if (depth > 8) return
    for (const c of arr(list).slice(0, 100_000)) {
      if (!isObj(c)) continue
      if (typeof c['bom-ref'] === 'string') components.set(c['bom-ref'], c)
      visit(c.components, depth + 1)
    }
  }
  visit(doc.components, 0)
  const vulns = arr(doc.vulnerabilities)
  if (vulns.length > MAX_RESULTS) issues.push({ code: 'truncated', detail: `${vulns.length}` })
  const drafts: Draft[] = []
  for (const v of vulns.slice(0, MAX_RESULTS)) {
    if (!isObj(v) || typeof v.id !== 'string') continue
    const ids = extractVulnIds([v.id, arr(v.references).map(r => (isObj(r) ? r.id : null))])
    const ratings = arr(v.ratings).filter(isObj)
    const score = ratings.map(r => r.score).find(s => typeof s === 'number')
    const label = ratings.map(r => str(r.severity)).find(s => !!s && s !== 'unknown')
    const fixed: string[] = []
    for (const a of arr(v.affects).slice(0, 100)) {
      if (drafts.length >= MAX_RESULTS) {
        if (!issues.some(i => i.code === 'truncated')) issues.push({ code: 'truncated', detail: 'affects' })
        break
      }
      if (!isObj(a) || typeof a.ref !== 'string') continue
      const comp = components.get(a.ref)
      const pkg = parsePurl(comp?.purl ?? a.ref) ?? (comp && typeof comp.name === 'string'
        ? { ecosystem: null, name: cleanText(comp.name, 255), version: typeof comp.version === 'string' ? cleanText(comp.version, 128) : null, fixed }
        : null)
      if (!pkg) continue
      drafts.push({
        suppressed: false,
        ruleId: v.id,
        title: str(v.description)?.split('\n')[0] ?? v.id,
        message: str(v.detail) ?? str(v.description) ?? '',
        tags: ['vulnerability'],
        path: null,
        startLine: null,
        endLine: null,
        snippet: '',
        cweSources: [arr(v.cwes)],
        vulnIds: ids.length ? ids : [],
        pkg,
        native: nativeKey({ label, score }),
        partial: null,
        secretHint: null,
        historical: false,
        originCommit: null,
      })
    }
  }
  return { findings: dedupe(drafts.map(d => finish(ctx, d))), issues }
}
