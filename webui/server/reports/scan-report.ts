// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Rapport d'une analyse (§ 6.3) : page HTML imprimable et PDF, produits par
// la console sans navigateur ni service externe (pdf-lib, comme le rapport
// mensuel F10). Il s'ouvre sur un résumé « En bref » rédigé pour un lecteur
// non technique, calculé SANS IA à partir du verdict et des comptes (il est
// donc toujours présent et toujours exact) ; le résumé IA de l'analyse (I5),
// s'il existe, est ajouté dans un encadré marqué « proposé par IA ».
// Les résultats sont ceux de la vue consolidée (F16, export de la 1.0.9) :
// un problème par ligne, avec les outils qui le confirment. Jamais la valeur
// d'un secret (elle n'est pas en base), jamais d'extrait de code.

import { outputErrorReason } from '#shared/output-error'
import { PDFDocument, StandardFonts } from 'pdf-lib'
import type { Queryable } from '../utils/db'
import { collectExport, toolsOf } from '../findings/export'
import type { FindingRow } from '../findings/triage'
import { SEVERITIES, type SeverityCounts } from './monthly'
import { admissibleRows } from './consolidated'
import { winAnsi, Writer } from './pdf'
import { declassableInTests } from '#shared/test-paths'
import type { SummaryCounts } from '../ai/summary-context'

/** Lignes détaillées dans le rapport (les plus graves d'abord) ; le reste est compté. */
export const REPORT_MAX_FINDINGS = 300
/**
 * 1.1.11 : à partir de ce nombre, les occurrences d'un même problème (gravité,
 * outils, titre) tiennent sur une ligne « × N » avec quelques emplacements :
 * 9 000 « assert_used » ne noient plus les problèmes graves.
 */
export const REPORT_GROUP_FROM = 4
/** Emplacements cités sur une ligne regroupée. */
const GROUP_SAMPLE = 3
/** Règles citées pour les résultats déclassés des tests. */
const TEST_GROUPS_MAX = 10
const OPEN_STATUSES = ['new', 'confirmed']
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

export interface ReportFinding {
  severity: string
  title: string
  tools: string[]
  location: string | null
  vulns: string[]
  status: string
  is_new: boolean
  secret: boolean
  /** 1.1.11 : occurrences regroupées sur cette ligne (1 = un seul résultat). */
  count?: number
  /** Autres emplacements cités d'une ligne regroupée. */
  more_locations?: string[]
  /** Vu seulement dans l'historique Git (fichier absent de la version analysée), avec son commit. */
  historical?: { commit: string | null } | null
}

/** 1.1.11 : résultats déclassés car dans les tests, regroupés par règle. */
export interface ReportTestGroup {
  severity: string
  title: string
  tools: string[]
  count: number
}

export interface ReportModule {
  id: string
  version: string
  status: string
  results: number | null
  duration_s: number | null
}

export interface ScanReportData {
  locale: 'fr' | 'en'
  generated_at: string
  project: { slug: string, name: string }
  scan: {
    id: string
    number: number
    ref: string
    commit: string | null
    trigger: string
    profile: string
    status: string
    verdict: string | null
    started_at: string | null
    finished_at: string | null
    duration_s: number | null
  }
  /** Raisons bloquantes du verdict (codes de VerdictDetails). */
  reasons: { code: string, count: number | null, severity: string | null, module: string | null }[]
  counts: {
    open: SeverityCounts
    new_open: SeverityCounts
    accepted: number
    false_positive: number
    fixed: number
    secrets: number
    /** 1.1.11 : secrets vus seulement dans l'historique Git. */
    secrets_historical?: number
    malicious: number
    kev: number
    /** 1.1.11 : ouverts mais déclassés car dans les tests (hors « open », hors verdict). */
    tests?: SeverityCounts
  }
  /** 1.1.11 : résultats déclassés des tests, par règle (les plus nombreux d'abord). */
  test_groups?: ReportTestGroup[]
  modules: ReportModule[]
  gaps: string[]
  findings: ReportFinding[]
  /** Problèmes ouverts comptés (hors tests déclassés), regroupés ou non. */
  findings_total: number
  /** Plus de résultats que le plafond de l'export (MAX_EXPORT_ROWS) : comptes partiels. */
  truncated: boolean
  ai: { text: string, model: string, digest: string | null } | null
}

const zero = (): SeverityCounts => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 })
const sum = (c: SeverityCounts) => SEVERITIES.reduce((n, s) => n + c[s], 0)

// ---- libellés --------------------------------------------------------------------------------

type Pair = readonly [fr: string, en: string]

/** Libellés : une ligne par texte, français puis anglais (« En bref » : phrases pour un public non technique). */
const L = {
  title: ['Rapport d\'analyse', 'Scan report'],
  scan: ['Analyse', 'Scan'],
  ref: ['Référence', 'Reference'],
  commit: ['Commit', 'Commit'],
  trigger: ['Déclenchement', 'Trigger'],
  profile: ['Profil', 'Profile'],
  started: ['Début', 'Started'],
  finished: ['Fin', 'Finished'],
  duration: ['Durée', 'Duration'],
  generated: ['Produit le', 'Generated on'],
  brief: ['En bref', 'In short'],
  details: ['Détail technique', 'Technical details'],
  verdict: ['Verdict', 'Verdict'],
  reasons: ['Ce qui bloque', 'What blocks'],
  counts: ['Problèmes ouverts par gravité', 'Open problems by severity'],
  sev: ['Gravité', 'Severity'],
  open: ['Ouverts', 'Open'],
  newOpen: ['Dont nouveaux', 'Of which new'],
  modules: ['Outils lancés', 'Tools run'],
  module: ['Outil', 'Tool'],
  version: ['Version', 'Version'],
  status: ['État', 'Status'],
  results: ['Résultats', 'Results'],
  coverage: ['Ce qui n\'a pas été analysé', 'What was not analysed'],
  noGap: ['Aucun trou de couverture signalé.', 'No coverage gap reported.'],
  findings: ['Problèmes à traiter', 'Problems to handle'],
  location: ['Emplacement', 'Location'],
  tools: ['Outils', 'Tools'],
  none: ['Aucun problème ouvert.', 'No open problem.'],
  more: ['{n} autres problèmes moins graves : voir la console.', '{n} more, less severe problems: see the console.'],
  times: ['× {n}', '× {n}'],
  andMore: ['et {n} autre(s) emplacement(s)', 'and {n} more location(s)'],
  historical: ['historique Git', 'Git history'],
  historicalAt: ['historique Git, commit {c}', 'Git history, commit {c}'],
  inTests: ['Dans les tests', 'In tests'],
  testsTitle: ['Déclassés car dans les tests', 'Downgraded because in tests'],
  testsNote: ['{n} résultat(s) d\'analyse de code (SAST, IaC, qualité) de gravité moyenne ou moins trouvé(s) dans les tests : affichés ici, hors verdict. Les résultats critiques ou élevés, les secrets et les dépendances des tests comptent toujours. Pour les compter, activer « Compter les résultats des tests » dans le quality gate du projet.', '{n} code analysis finding(s) (SAST, IaC, quality) of medium or lower severity found in tests: shown here, left out of the verdict. Critical and high findings, secrets and dependencies in tests always count. To count them, turn on "Count findings in tests" in the project\'s quality gate.'],
  occurrences: ['Occurrences', 'Occurrences'],
  isNew: ['nouveau', 'new'],
  truncated: ['Analyse très volumineuse : seuls les 20 000 premiers résultats sont comptés ici ; la console donne la liste complète.', 'Very large scan: only the first 20,000 results are counted here; the console has the full list.'],
  ai: ['Résumé proposé par IA', 'Summary proposed by AI'],
  aiNote: ['Texte proposé par IA ({model}), à vérifier : il ne décide rien.', 'Text proposed by AI ({model}), to be checked: it decides nothing.'],
  footer: ['Scanoria · rapport produit par l\'appliance ; aucune valeur de secret ni extrait de code.', 'Scanoria · report produced by the appliance; no secret value or code excerpt.'],
  page: ['Page', 'Page'],
  sevNames: {
    critical: ['critique', 'critical'],
    high: ['élevée', 'high'],
    medium: ['moyenne', 'medium'],
    low: ['faible', 'low'],
    info: ['info', 'info'],
  },
  reasonNames: {
    'malicious-package': ['Paquets malveillants', 'Malicious packages'],
    'secret': ['Secrets', 'Secrets'],
    'vuln': ['Dépendances vulnérables', 'Vulnerable dependencies'],
    'sast': ['Analyse du code (SAST)', 'Code analysis (SAST)'],
    'iac': ['Infrastructure en code (IaC)', 'Infrastructure as code (IaC)'],
    'other': ['Autres résultats', 'Other findings'],
    'module-error': ['Outil en échec', 'Tool failed'],
    'module-missing': ['Outil absent', 'Tool missing'],
    'output-invalid': ['Sortie d\'outil invalide', 'Invalid tool output'],
    'feed-stale': ['Base de vulnérabilités trop ancienne', 'Vulnerability database too old'],
    'license-denied': ['Licences interdites', 'Denied licenses'],
    'kev': ['Vulnérabilités exploitées activement (KEV)', 'Actively exploited vulnerabilities (KEV)'],
    'epss': ['Forte probabilité d\'exploitation (EPSS)', 'High exploit probability (EPSS)'],
    'quarantine': ['Dépendances trop récentes', 'Dependencies too recent'],
    'critical-chain': ['Chaînes toxiques du chemin critique', 'Critical path toxic chains'],
    'critical-score': ['Résultats en zone critique', 'Findings in a critical zone'],
    'critical-coverage': ['Chemin critique non calculé en entier', 'Critical path not fully computed'],
    'exploit-maturity': ['Exploitation au-dessus du seuil', 'Exploitation above the threshold'],
    'threat': ['Indice de menace au-dessus du seuil', 'Threat index above the threshold'],
    'registry-signal': ['Dépendances signalées par leur registre', 'Dependencies flagged by their registry'],
  },
  verdicts: {
    passed: ['favorable', 'passed'],
    failed: ['défavorable', 'failed'],
    inconclusive: ['non concluant', 'inconclusive'],
  },
  triggers: {
    manual: ['à la main', 'manual'],
    schedule: ['planifiée', 'scheduled'],
    webhook: ['webhook', 'webhook'],
    api: ['API', 'API'],
    poll: ['nouveau commit', 'new commit'],
    release: ['release', 'release'],
  },
  bPassed: ['Rien de bloquant : cette version respecte les règles de sécurité fixées pour le projet.', 'Nothing blocking: this version meets the security rules set for the project.'],
  bFailed: ['Cette version ne respecte pas les règles de sécurité fixées pour le projet : elle ne doit pas être publiée en l\'état.', 'This version does not meet the security rules set for the project: it must not be released as is.'],
  bInconclusive: ['L\'analyse n\'a pas pu tout vérifier : par prudence, le résultat compte comme bloquant tant que ce n\'est pas réglé.', 'The scan could not check everything: to be safe, the result counts as blocking until this is solved.'],
  bNoVerdict: ['L\'analyse n\'est pas allée au bout : aucun verdict n\'a été rendu.', 'The scan did not complete: no verdict was issued.'],
  bRunning: ['L\'analyse est encore en cours : ce rapport est provisoire.', 'The scan is still running: this report is provisional.'],
  bOpen0: ['Aucun problème de sécurité à traiter n\'a été trouvé.', 'No security problem to handle was found.'],
  bOpen: ['{n} problème(s) à traiter, dont {g} grave(s) (gravité critique ou élevée).', '{n} problem(s) to handle, {g} of them serious (critical or high severity).'],
  bNew: ['{n} sont apparus depuis l\'analyse précédente.', '{n} appeared since the previous scan.'],
  bSecrets: ['{n} secret(s) possible(s) (mot de passe, clé ou jeton) signalé(s) par les outils de secrets : à vérifier un par un. Un secret réel doit être changé, le retirer du code ne suffit pas.', '{n} possible secret(s) (password, key or token) reported by the secret scanners: check them one by one. A real secret must be changed, removing it from the code is not enough.'],
  bSecretsHistory: ['Dont {n} vu(s) seulement dans l\'historique Git (fichier absent de la version analysée) : le commit est indiqué dans la liste.', '{n} of them only seen in the Git history (file absent from the analysed version): the commit is shown in the list.'],
  bTests: ['{n} résultat(s) d\'analyse de code trouvé(s) dans les tests sont déclassés : hors verdict, listés à part.', '{n} code analysis finding(s) found in tests are downgraded: left out of the verdict, listed apart.'],
  bMalicious: ['{n} dépendance(s) sont des paquets malveillants connus : à retirer immédiatement.', '{n} dependency(ies) are known malicious packages: remove them now.'],
  bKev: ['{n} problème(s) touchent une faille déjà exploitée par des attaquants.', '{n} problem(s) involve a flaw already exploited by attackers.'],
  bAccepted: ['{n} problème(s) ont été acceptés pour un temps, avec un motif et une date de fin.', '{n} problem(s) were accepted for a time, with a reason and an end date.'],
  bGaps: ['Certaines parties n\'ont pas pu être vérifiées ({n}) : voir la section « Ce qui n\'a pas été analysé ».', 'Some parts could not be checked ({n}): see the section "What was not analysed".'],
  bTodo: ['À faire', 'To do'],
  aFix: ['Corriger d\'abord les problèmes critiques et élevés listés plus bas.', 'Fix the critical and high problems listed below first.'],
  aSecrets: ['Vérifier les secrets signalés ; changer ceux qui sont réels (et vérifier qu\'ils n\'ont pas été utilisés), classer les autres en faux positif.', 'Check the reported secrets; change the real ones (and check they were not used), mark the others as false positives.'],
  aMalicious: ['Retirer les paquets malveillants.', 'Remove the malicious packages.'],
  aRetry: ['Relancer l\'analyse une fois l\'incident réglé ; contacter l\'administrateur de l\'appliance s\'il persiste.', 'Run the scan again once the incident is solved; contact the appliance administrator if it persists.'],
  aNothing: ['Rien à faire : la version peut suivre son cours.', 'Nothing to do: the version can proceed.'],
} as const satisfies Record<string, Pair | Record<string, Pair>>

type Words = { [K in keyof typeof L]: (typeof L)[K] extends Pair ? string : Record<string, string> }

function words(i: 0 | 1): Words {
  return Object.fromEntries(Object.entries(L).map(([k, v]) => [k, isPair(v) ? v[i] : Object.fromEntries(Object.entries(v).map(([kk, p]) => [kk, (p as Pair)[i]]))])) as Words
}

function isPair(v: unknown): v is Pair {
  return Array.isArray(v)
}

const T: Record<'fr' | 'en', Words> = { fr: words(0), en: words(1) }

function fill(tpl: string, v: Record<string, string | number>): string {
  return tpl.replace(/\{(\w+)\}/g, (_m, k: string) => String(v[k] ?? '—'))
}

// ---- données -----------------------------------------------------------------------------------

interface ScanRow {
  id: string
  number: number
  ref: string
  commit_sha: string | null
  trigger: string
  profile: string
  status: string
  verdict: string | null
  verdict_details: { rules?: { count_test_paths?: unknown }, reasons?: { code?: unknown, blocking?: unknown, count?: unknown, severity?: unknown, module?: unknown }[] } | null
  coverage: { gaps?: unknown[] } | null
  started_at: Date | null
  finished_at: Date | null
  slug: string
  name: string
  ai_opt_out: boolean
}

/** Trou de couverture en une ligne lisible (les formes connues ; les autres par leur code). */
export function gapLine(g: unknown, locale: 'fr' | 'en'): string | null {
  if (!g || typeof g !== 'object') return null
  const o = g as Record<string, unknown>
  const s = (k: string) => (typeof o[k] === 'string' ? o[k] as string : null)
  const fr = locale === 'fr'
  switch (o.kind) {
    case 'not-applicable': return null // aucun fichier concerné : ce n'est pas un trou (V6)
    case 'language-without-module': return fr ? `Langage sans outil d'analyse : ${s('language') ?? '?'}` : `Language without analysis tool: ${s('language') ?? '?'}`
    case 'lockfile-missing': return fr ? `Fichier de verrouillage absent pour ${s('manifest') ?? '?'}` : `Lockfile missing for ${s('manifest') ?? '?'}`
    case 'skipped-files': return fr ? `${Number(o.count) || 0} fichier(s) non analysé(s) (taille, binaires, exclusions)` : `${Number(o.count) || 0} file(s) not analysed (size, binaries, exclusions)`
    case 'output-truncated': return fr ? `Sortie de ${s('module') ?? '?'} tronquée` : `Output of ${s('module') ?? '?'} truncated`
    case 'output-error': {
      // 1.1.12 : raison précise (outputErrorReason), sinon le libellé générique.
      const why = s('code') && (s('reason') || s('sample') || s('detail'))
        ? outputErrorReason({ code: s('code')!, output: s('output'), detail: s('detail'), sample: s('sample') }, locale).slice(0, 300)
        : null
      if (why) return fr ? `Sortie de ${s('module') ?? '?'} rejetée : ${why}` : `Output of ${s('module') ?? '?'} rejected: ${why}`
      return fr ? `Sortie de ${s('module') ?? '?'} illisible` : `Output of ${s('module') ?? '?'} unreadable`
    }
    case 'forge-only': return fr ? `${Number(o.count) || 0} alerte(s) de la forge sans résultat de Scanoria` : `${Number(o.count) || 0} forge alert(s) without a Scanoria finding`
    case 'ai-module-failed': return fr ? `Module d'analyse IA ${s('module') ?? '?'} en échec` : `AI analysis module ${s('module') ?? '?'} failed`
    case 'sbom-fallback': return fr ? `${s('module') ?? '?'} a relu le dépôt faute de SBOM` : `${s('module') ?? '?'} read the repository for lack of an SBOM`
    case 'interfile-partial': return fr
      ? `${s('module') ?? '?'} : suivi des données entre fichiers ${s('reason') === 'failed' ? 'en échec' : 'incomplet (délai)'}, suivi entre fonctions complet`
      : `${s('module') ?? '?'}: cross-file data tracking ${s('reason') === 'failed' ? 'failed' : 'incomplete (timeout)'}, cross-function tracking complete`
    case 'witness-missed': return fr
      ? `${s('module') ?? '?'} : ${Number(o.count) || 0} défaut(s) témoin(s) sur ${Number(o.total) || 0} non trouvé(s) en ${s('language') ?? '?'} (dossier ${s('path') ?? '?'})`
      : `${s('module') ?? '?'}: ${Number(o.count) || 0} of ${Number(o.total) || 0} planted flaw(s) not found in ${s('language') ?? '?'} (folder ${s('path') ?? '?'})`
    case 'transitive-unresolved': return fr
      ? `${s('module') ?? '?'} : dépendances transitives non résolues (${s('reason') === 'failed' ? 'résolution en échec' : 'service injoignable'}), dépendances déclarées seulement`
      : `${s('module') ?? '?'}: transitive dependencies not resolved (${s('reason') === 'failed' ? 'resolution failed' : 'service unreachable'}), declared dependencies only`
  }
  if (s('category')) return fr ? `Catégorie non couverte : ${s('category')}` : `Category not covered: ${s('category')}`
  if (s('module')) return fr ? `Outil indisponible : ${s('module')}` : `Tool unavailable: ${s('module')}`
  return null
}

function location(r: FindingRow): string | null {
  if (r.path) return `${r.path}${r.start_line ? `:${r.start_line}` : ''}`
  if (r.package) return `${r.package.name}${r.package.version ? `@${r.package.version}` : ''}`
  return null
}

function reportFinding(r: FindingRow): ReportFinding {
  return {
    severity: r.severity, title: r.title.slice(0, 300), tools: toolsOf(r), location: location(r)?.slice(0, 300) ?? null,
    vulns: r.vuln_ids.slice(0, 5), status: r.status, is_new: r.is_new, secret: !!r.secret_type, count: 1,
    historical: r.historical ? { commit: r.origin_commit ? r.origin_commit.slice(0, 12) : null } : null,
  }
}

const groupKey = (r: { severity: string, title: string, secret_type?: string | null, historical?: boolean }, tools: string[]) =>
  `${r.severity}\u001f${tools.join(',')}\u001f${r.title}\u001f${r.secret_type ? 's' : ''}${r.historical ? 'h' : ''}`

/**
 * 1.1.11 : lignes du rapport, dans l'ordre de la liste triée (plus graves d'abord).
 * Un même problème (gravité, outils, titre) vu au moins REPORT_GROUP_FROM fois tient
 * sur une ligne « × N » à la place de sa première occurrence ; les autres sont rangées
 * à part. Le total d'occurrences est inchangé.
 */
export function groupFindings(open: FindingRow[]): ReportFinding[] {
  const groups = new Map<string, FindingRow[]>()
  for (const r of open) {
    const k = groupKey(r, toolsOf(r))
    const g = groups.get(k)
    if (g) g.push(r)
    else groups.set(k, [r])
  }
  const out: ReportFinding[] = []
  for (const g of groups.values()) {
    if (g.length < REPORT_GROUP_FROM) {
      out.push(...g.map(reportFinding))
      continue
    }
    const first = reportFinding(g[0]!)
    const locs = g.slice(1, GROUP_SAMPLE).map(location).filter((x): x is string => !!x).map(x => x.slice(0, 300))
    out.push({ ...first, count: g.length, more_locations: locs, is_new: g.some(r => r.is_new), vulns: first.vulns })
  }
  return out.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9))
}

/** Résultats déclassés des tests, par règle (gravité, outils, titre), les plus nombreux d'abord. */
export function testGroups(rows: FindingRow[]): ReportTestGroup[] {
  const groups = new Map<string, ReportTestGroup>()
  for (const r of rows) {
    const tools = toolsOf(r)
    const k = groupKey(r, tools)
    const g = groups.get(k)
    if (g) g.count += 1
    else groups.set(k, { severity: r.severity, title: r.title.slice(0, 300), tools, count: 1 })
  }
  return [...groups.values()]
    .sort((a, b) => b.count - a.count || (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || a.title.localeCompare(b.title))
    .slice(0, TEST_GROUPS_MAX)
}

/** Nombre de résultats ouverts que représentent des lignes du rapport. */
const occurrences = (list: ReportFinding[]) => list.reduce((n, f) => n + (f.count ?? 1), 0)

/** Données du rapport ; null si l'analyse n'existe pas. */
export async function buildScanReport(db: Queryable, scanId: string, locale: 'fr' | 'en', now = new Date()): Promise<ScanReportData | null> {
  const s = (await db.query<ScanRow>(
    `SELECT s.id::text, s.number, s.ref, s.commit_sha, s.trigger, pr.slug AS profile, s.status, s.verdict, s.verdict_details, s.coverage,
            s.started_at, s.finished_at, p.slug, p.name, p.ai_opt_out
       FROM scans s JOIN projects p ON p.id = s.project_id JOIN profiles pr ON pr.id = s.profile_id WHERE s.id = $1`, [scanId])).rows[0]
  if (!s) return null
  // 1.1.26 : tests compris, le rapport les déclasse lui-même selon la règle figée du verdict.
  const exp = await collectExport(db, { scan_id: scanId, grouped: true, tests: 'show' })
  const rows = await admissibleRows(db, exp.items)
  // 1.1.11 : même déclassement des tests que le verdict de l'analyse (règle figée
  // count_test_paths) ; un verdict d'avant la 1.1.11 n'a pas la règle : rien n'est déclassé.
  const declassTests = s.verdict_details?.rules?.count_test_paths === false
  const counts: ScanReportData['counts'] = { open: zero(), new_open: zero(), accepted: 0, false_positive: 0, fixed: 0, secrets: 0, secrets_historical: 0, malicious: 0, kev: 0, tests: zero() }
  const open: FindingRow[] = []
  const inTests: FindingRow[] = []
  for (const r of rows) {
    const sev = (SEVERITIES as readonly string[]).includes(r.severity) ? r.severity as keyof SeverityCounts : 'info'
    if (OPEN_STATUSES.includes(r.status)) {
      if (declassTests && declassableInTests(r)) {
        inTests.push(r)
        counts.tests![sev] += 1
        continue
      }
      open.push(r)
      counts.open[sev] += 1
      if (r.is_new) counts.new_open[sev] += 1
      if (r.secret_type) {
        counts.secrets += 1
        if (r.historical) counts.secrets_historical! += 1
      }
      if (r.malicious) counts.malicious += 1
      if (r.kev) counts.kev += 1
    }
    else if (r.status === 'accepted') counts.accepted += 1
    else if (r.status === 'false-positive') counts.false_positive += 1
    else if (r.status === 'fixed') counts.fixed += 1
  }
  open.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || Number(b.is_new) - Number(a.is_new) || a.title.localeCompare(b.title))
  const mods = await db.query<{ module_id: string, module_version: string, status: string, results_count: number | null, duration_ms: number | null }>(
    `SELECT module_id, module_version, status, results_count, duration_ms FROM scan_modules WHERE scan_id = $1 ORDER BY module_id`, [scanId])
  let ai: ScanReportData['ai'] = null
  if (!s.ai_opt_out) {
    const t = (await db.query<{ output: Record<string, unknown> | null, model: string | null, model_digest: string | null }>(
      `SELECT output, model, model_digest FROM ai_tasks
        WHERE kind = 'summarize-scan' AND subject_type = 'scan' AND subject_id = $1 AND status = 'done' AND output IS NOT NULL
        ORDER BY (locale = $2) DESC, finished_at DESC NULLS LAST LIMIT 1`, [scanId, locale])).rows[0]
    const text = ['headline', 'changes'].map(k => t?.output?.[k]).filter((x): x is string => typeof x === 'string' && x.length > 0).join(' ')
    if (t && text) ai = { text: text.slice(0, 2000), model: t.model ?? '?', digest: t.model_digest }
  }
  const iso = (d: Date | null) => (d ? d.toISOString() : null)
  const reasons = (s.verdict_details?.reasons ?? [])
    .filter(r => r && r.blocking === true && typeof r.code === 'string')
    .slice(0, 20)
    .map(r => ({
      code: String(r.code).slice(0, 64),
      count: typeof r.count === 'number' ? r.count : null,
      severity: typeof r.severity === 'string' ? r.severity : null,
      module: typeof r.module === 'string' ? r.module.slice(0, 64) : null,
    }))
  return {
    locale,
    generated_at: now.toISOString(),
    project: { slug: s.slug, name: s.name },
    scan: {
      id: s.id, number: s.number, ref: s.ref, commit: s.commit_sha, trigger: s.trigger, profile: s.profile, status: s.status, verdict: s.verdict,
      started_at: iso(s.started_at), finished_at: iso(s.finished_at),
      duration_s: s.started_at && s.finished_at ? Math.max(0, Math.round((s.finished_at.getTime() - s.started_at.getTime()) / 1000)) : null,
    },
    reasons,
    counts,
    modules: mods.rows.map(m => ({
      id: m.module_id, version: m.module_version.slice(0, 64), status: m.status, results: m.results_count,
      duration_s: m.duration_ms === null ? null : Math.round(m.duration_ms / 1000),
    })),
    gaps: (Array.isArray(s.coverage?.gaps) ? s.coverage.gaps : []).map(g => gapLine(g, locale)).filter((x): x is string => !!x).slice(0, 50),
    findings: groupFindings(open).slice(0, REPORT_MAX_FINDINGS),
    findings_total: open.length,
    test_groups: testGroups(inTests),
    truncated: exp.truncated,
    ai,
  }
}

// ---- « En bref » -------------------------------------------------------------------------------

export interface PlainSummary {
  headline: string
  facts: string[]
  actions: string[]
}

/** Résumé pour un lecteur non technique, sans IA : toujours exact, toujours présent. */
export function plainSummary(d: ScanReportData): PlainSummary {
  const t = T[d.locale]
  const running = ['queued', 'dispatched', 'running', 'ingesting'].includes(d.scan.status)
  const headline = running
    ? t.bRunning
    : d.scan.verdict === 'passed'
      ? t.bPassed
      : d.scan.verdict === 'failed'
        ? t.bFailed
        : d.scan.verdict === 'inconclusive'
          ? t.bInconclusive
          : t.bNoVerdict
  const open = sum(d.counts.open)
  const serious = d.counts.open.critical + d.counts.open.high
  const facts: string[] = [open ? fill(t.bOpen, { n: open, g: serious }) : t.bOpen0]
  const fresh = sum(d.counts.new_open)
  if (open && fresh) facts.push(fill(t.bNew, { n: fresh }))
  if (d.counts.secrets) facts.push(fill(t.bSecrets, { n: d.counts.secrets }))
  if (d.counts.secrets && d.counts.secrets_historical) facts.push(fill(t.bSecretsHistory, { n: d.counts.secrets_historical }))
  const tests = d.counts.tests ? sum(d.counts.tests) : 0
  if (tests) facts.push(fill(t.bTests, { n: tests }))
  if (d.counts.malicious) facts.push(fill(t.bMalicious, { n: d.counts.malicious }))
  if (d.counts.kev) facts.push(fill(t.bKev, { n: d.counts.kev }))
  if (d.counts.accepted) facts.push(fill(t.bAccepted, { n: d.counts.accepted }))
  if (d.gaps.length) facts.push(fill(t.bGaps, { n: d.gaps.length }))
  if (d.truncated) facts.push(t.truncated)
  const actions: string[] = []
  if (d.counts.malicious) actions.push(t.aMalicious)
  if (d.counts.secrets) actions.push(t.aSecrets)
  if (serious) actions.push(t.aFix)
  if (d.scan.status === 'error' || d.scan.verdict === 'inconclusive') actions.push(t.aRetry)
  if (!actions.length && d.scan.verdict === 'passed') actions.push(t.aNothing)
  return { headline, facts, actions }
}

/** Raison bloquante en clair : « Analyse du code (SAST) · 13 · élevée ». */
function reasonLine(r: ScanReportData['reasons'][number], t: Words, times: string): string {
  return [t.reasonNames[r.code] ?? r.code, r.count !== null && r.count > 0 && !r.module ? `${times} ${r.count}` : '',
    r.severity ? t.sevNames[r.severity] ?? r.severity : '', r.module ?? ''].filter(Boolean).join(' · ')
}

/** Emplacement d'une ligne : historique Git signalé, autres emplacements d'une ligne regroupée. */
function locationText(f: ReportFinding, t: Words): string {
  let loc = f.location ?? '—'
  if (f.historical) loc += ` (${f.historical.commit ? fill(t.historicalAt, { c: f.historical.commit }) : t.historical})`
  const n = f.count ?? 1
  if (n > 1) {
    const more = f.more_locations ?? []
    loc = [loc, ...more].join(', ')
    const rest = n - 1 - more.length
    if (rest > 0) loc += ` ${fill(t.andMore, { n: rest })}`
  }
  return loc
}

/** Titre d'une ligne, avec « × N » pour une ligne regroupée. */
function titleText(f: ReportFinding, t: Words): string {
  const n = f.count ?? 1
  return `${f.title}${vulnSuffix(f)}${n > 1 ? ` ${fill(t.times, { n })}` : ''}`
}

/** Identifiants de vulnérabilité absents du titre, entre parenthèses. */
function vulnSuffix(f: ReportFinding): string {
  const extra = f.vulns.filter(v => !f.title.includes(v))
  return extra.length ? ` (${extra.join(', ')})` : ''
}

// ---- HTML --------------------------------------------------------------------------------------

function esc(v: unknown): string {
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')
}

function when(iso: string | null): string {
  return iso ? `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC` : '—'
}

function durationText(s: number | null): string {
  if (s === null) return '—'
  return s >= 60 ? `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s` : `${s} s`
}

const SEV_CSS: Record<string, string> = { critical: '#991b1b', high: '#c2410c', medium: '#a16207', low: '#1d4ed8', info: '#4b5563' }

/**
 * Page HTML autonome et imprimable (aucune ressource externe, aucun script) :
 * tout texte est échappé, y compris les titres et chemins venus des outils.
 */
export function scanReportHtml(d: ScanReportData): string {
  const t = T[d.locale]
  const b = plainSummary(d)
  const sep = d.locale === 'fr' ? ' : ' : ': '
  const verdictClass = d.scan.verdict === 'passed' ? 'ok' : d.scan.verdict ? 'ko' : 'na'
  const meta: [string, string][] = [
    [t.ref, d.scan.ref], [t.commit, d.scan.commit ? d.scan.commit.slice(0, 12) : '—'],
    [t.trigger, t.triggers[d.scan.trigger] ?? d.scan.trigger], [t.profile, d.scan.profile],
    [t.started, when(d.scan.started_at)], [t.finished, when(d.scan.finished_at)],
    [t.duration, durationText(d.scan.duration_s)],
  ]
  const out: string[] = []
  out.push(`<!doctype html><html lang="${d.locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">`)
  out.push(`<title>${esc(`${t.title} · ${d.project.name} #${d.scan.number}`)}</title>`)
  out.push(`<style>
:root{--fg:#111827;--muted:#6b7280;--line:#e5e7eb;--bg:#fff;--soft:#f9fafb}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:960px;margin:0 auto;padding:32px 16px}h1{font-size:24px;margin:0}h2{font-size:17px;margin:28px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
.sub{color:var(--muted);margin:2px 0 16px}.brief{border:1px solid var(--line);border-left:6px solid #6b7280;border-radius:6px;padding:14px 18px;background:var(--soft)}
.brief.ok{border-left-color:#15803d}.brief.ko{border-left-color:#b91c1c}.brief p.head{font-size:16px;font-weight:600;margin:0 0 8px}
.brief ul{margin:4px 0;padding-left:20px}.ai{border:1px solid #c4b5fd;background:#f5f3ff;border-radius:6px;padding:10px 14px;margin-top:12px}.ai .mark{font-size:12px;color:#6b21a8}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 16px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--soft);font-weight:600}td.loc{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
.sev{font-weight:600;white-space:nowrap}.new{font-size:11px;border:1px solid var(--line);border-radius:4px;padding:0 4px;margin-left:4px;color:var(--muted)}
.wrap{overflow-x:auto}footer{color:var(--muted);font-size:12px;margin-top:32px}.print{float:right}
@media print{main{padding:0;max-width:none}.print{display:none}h2{break-after:avoid}tr{break-inside:avoid}.brief,.ai{break-inside:avoid}}
</style></head><body><main>`)
  out.push(`<h1>${esc(t.title)}</h1>`)
  out.push(`<p class="sub">${esc(`${d.project.name} (${d.project.slug}) · ${t.scan} #${d.scan.number} · ${t.verdict}${sep}${d.scan.verdict ? t.verdicts[d.scan.verdict] ?? d.scan.verdict : '—'} · ${t.generated} ${when(d.generated_at)}`)}</p>`)
  out.push(`<section class="brief ${verdictClass}"><h2 style="margin-top:0;border:0">${esc(t.brief)}</h2><p class="head">${esc(b.headline)}</p><ul>${b.facts.map(f => `<li>${esc(f)}</li>`).join('')}</ul>`)
  if (b.actions.length) out.push(`<p style="margin:8px 0 0;font-weight:600">${esc(t.bTodo)}</p><ul>${b.actions.map(a => `<li>${esc(a)}</li>`).join('')}</ul>`)
  out.push('</section>')
  if (d.ai) {
    const mark = fill(t.aiNote, { model: `${d.ai.model}${d.ai.digest ? ` ${d.ai.digest.slice(0, 19)}` : ''}` })
    out.push(`<section class="ai"><p class="mark">${esc(t.ai)} · ${esc(mark)}</p><p style="margin:4px 0 0">${esc(d.ai.text)}</p></section>`)
  }
  out.push(`<h2>${esc(t.details)}</h2><dl>${meta.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`)
  if (d.reasons.length) {
    out.push(`<h2>${esc(t.reasons)}</h2><ul>${d.reasons.map(r => `<li>${esc(reasonLine(r, t, '×'))}</li>`).join('')}</ul>`)
  }
  const tests = d.counts.tests && sum(d.counts.tests) ? d.counts.tests : null
  out.push(`<h2>${esc(t.counts)}</h2><div class="wrap"><table><thead><tr><th>${esc(t.sev)}</th><th>${esc(t.open)}</th><th>${esc(t.newOpen)}</th>${tests ? `<th>${esc(t.inTests)}</th>` : ''}</tr></thead><tbody>`)
  for (const s of SEVERITIES) out.push(`<tr><td class="sev" style="color:${SEV_CSS[s]}">${esc(t.sevNames[s])}</td><td>${d.counts.open[s]}</td><td>${d.counts.new_open[s]}</td>${tests ? `<td>${tests[s]}</td>` : ''}</tr>`)
  out.push('</tbody></table></div>')
  out.push(`<h2>${esc(t.findings)}</h2>`)
  if (!d.findings.length) out.push(`<p>${esc(t.none)}</p>`)
  else {
    out.push(`<div class="wrap"><table><thead><tr><th>${esc(t.sev)}</th><th>${esc(t.findings)}</th><th>${esc(t.location)}</th><th>${esc(t.tools)}</th></tr></thead><tbody>`)
    for (const f of d.findings) {
      out.push(`<tr><td class="sev" style="color:${SEV_CSS[f.severity] ?? '#4b5563'}">${esc(t.sevNames[f.severity] ?? f.severity)}</td><td>${esc(titleText(f, t))}${f.is_new ? `<span class="new">${esc(t.isNew)}</span>` : ''}</td><td class="loc">${esc(locationText(f, t))}</td><td>${esc(f.tools.join(', '))}</td></tr>`)
    }
    out.push('</tbody></table></div>')
    const rest = d.findings_total - occurrences(d.findings)
    if (rest > 0) out.push(`<p>${esc(fill(t.more, { n: rest }))}</p>`)
  }
  if (tests) {
    out.push(`<h2>${esc(t.testsTitle)}</h2><p>${esc(fill(t.testsNote, { n: sum(tests) }))}</p>`)
    if (d.test_groups?.length) {
      out.push(`<div class="wrap"><table><thead><tr><th>${esc(t.sev)}</th><th>${esc(t.findings)}</th><th>${esc(t.occurrences)}</th><th>${esc(t.tools)}</th></tr></thead><tbody>`)
      for (const g of d.test_groups) out.push(`<tr><td class="sev" style="color:${SEV_CSS[g.severity] ?? '#4b5563'}">${esc(t.sevNames[g.severity] ?? g.severity)}</td><td>${esc(g.title)}</td><td>${g.count}</td><td>${esc(g.tools.join(', '))}</td></tr>`)
      out.push('</tbody></table></div>')
    }
  }
  out.push(`<h2>${esc(t.coverage)}</h2>`)
  out.push(d.gaps.length ? `<ul>${d.gaps.map(g => `<li>${esc(g)}</li>`).join('')}</ul>` : `<p>${esc(t.noGap)}</p>`)
  out.push(`<h2>${esc(t.modules)}</h2><div class="wrap"><table><thead><tr><th>${esc(t.module)}</th><th>${esc(t.version)}</th><th>${esc(t.status)}</th><th>${esc(t.results)}</th><th>${esc(t.duration)}</th></tr></thead><tbody>`)
  for (const m of d.modules) out.push(`<tr><td>${esc(m.id)}</td><td>${esc(m.version)}</td><td>${esc(m.status)}</td><td>${m.results ?? '—'}</td><td>${esc(durationText(m.duration_s))}</td></tr>`)
  out.push('</tbody></table></div>')
  out.push(`<footer>${esc(t.footer)}</footer></main></body></html>`)
  return out.join('\n')
}

// ---- PDF ---------------------------------------------------------------------------------------

/** PDF A4 du rapport (polices standard, aucun fichier lu). Même entrée, même document. */
export async function scanReportPdf(d: ScanReportData): Promise<Uint8Array> {
  const t = T[d.locale]
  const b = plainSummary(d)
  const sep = d.locale === 'fr' ? ' : ' : ': '
  const at = new Date(d.generated_at)
  const doc = await PDFDocument.create()
  doc.setTitle(winAnsi(`${t.title} ${d.project.slug} #${d.scan.number}`))
  doc.setAuthor('Scanoria')
  doc.setProducer('Scanoria')
  doc.setCreator('Scanoria')
  doc.setCreationDate(at)
  doc.setModificationDate(at)
  const font = await doc.embedFont(StandardFonts.Helvetica)
  const bold = await doc.embedFont(StandardFonts.HelveticaBold)
  const w = new Writer(doc, font, bold, t.footer, t.page)

  w.text(t.title, { size: 20, bold: true })
  w.text(`${d.project.name} (${d.project.slug}) · ${t.scan} #${d.scan.number}`, { size: 12 })
  w.text(`${t.verdict}${sep}${d.scan.verdict ? t.verdicts[d.scan.verdict] ?? d.scan.verdict : '—'} · ${t.generated} ${when(d.generated_at)}`, { size: 9, color: [0.4, 0.4, 0.45] })

  w.heading(t.brief)
  const colour: [number, number, number] = d.scan.verdict === 'passed' ? [0.08, 0.5, 0.24] : d.scan.verdict ? [0.7, 0.11, 0.11] : [0.3, 0.3, 0.35]
  w.text(b.headline, { size: 12, bold: true, color: colour })
  for (const f of b.facts) w.text(`• ${f}`, { indent: 8 })
  if (b.actions.length) {
    w.y -= 4
    w.text(t.bTodo, { bold: true })
    for (const a of b.actions) w.text(`• ${a}`, { indent: 8 })
  }
  if (d.ai) {
    w.y -= 8
    w.box([
      { s: t.ai, bold: true, size: 11 },
      { s: fill(t.aiNote, { model: `${d.ai.model}${d.ai.digest ? ` ${d.ai.digest.slice(0, 19)}` : ''}` }), size: 8 },
      { s: d.ai.text },
    ])
  }

  w.heading(t.details)
  w.text(`${t.ref}${sep}${d.scan.ref} · ${t.commit}${sep}${d.scan.commit ? d.scan.commit.slice(0, 12) : '—'}`)
  w.text(`${t.trigger}${sep}${t.triggers[d.scan.trigger] ?? d.scan.trigger} · ${t.profile}${sep}${d.scan.profile}`)
  w.text(`${t.started}${sep}${when(d.scan.started_at)} · ${t.finished}${sep}${when(d.scan.finished_at)} · ${t.duration}${sep}${durationText(d.scan.duration_s)}`)
  if (d.reasons.length) {
    w.text(t.reasons, { bold: true })
    for (const r of d.reasons) w.text(`• ${reasonLine(r, t, 'x')}`, { indent: 8 })
  }

  w.heading(t.counts)
  const pdfTests = d.counts.tests && sum(d.counts.tests) ? d.counts.tests : null
  w.severityTable([
    { label: t.open, values: d.counts.open }, { label: t.newOpen, values: d.counts.new_open },
    ...(pdfTests ? [{ label: t.inTests, values: pdfTests }] : []),
  ], t.sev)

  w.heading(t.findings)
  if (!d.findings.length) w.text(t.none)
  for (const f of d.findings) {
    w.text(`[${t.sevNames[f.severity] ?? f.severity}] ${titleText(f, t).replace('×', 'x')}${f.is_new ? ` · ${t.isNew}` : ''}`, { bold: f.severity === 'critical' || f.severity === 'high' })
    w.text(`${locationText(f, t)} · ${f.tools.join(', ')}`, { size: 8, indent: 12, color: [0.4, 0.4, 0.45] })
  }
  const pdfRest = d.findings_total - occurrences(d.findings)
  if (pdfRest > 0) w.text(fill(t.more, { n: pdfRest }))
  if (pdfTests) {
    w.heading(t.testsTitle)
    w.text(fill(t.testsNote, { n: sum(pdfTests) }))
    for (const g of d.test_groups ?? []) w.text(`• [${t.sevNames[g.severity] ?? g.severity}] ${g.title} x ${g.count} · ${g.tools.join(', ')}`, { indent: 8, size: 9 })
  }

  w.heading(t.coverage)
  if (!d.gaps.length) w.text(t.noGap)
  for (const g of d.gaps) w.text(`• ${g}`, { indent: 8 })

  w.heading(t.modules)
  for (const m of d.modules) {
    w.text(`• ${m.id} ${m.version} · ${m.status} · ${t.results.toLowerCase()}${sep}${m.results ?? '—'} · ${durationText(m.duration_s)}`, { indent: 8, size: 9 })
  }
  return await doc.save({ useObjectStreams: false })
}

/** Comptes du rapport (console, droits complets) à joindre au résumé ; null si l'analyse est introuvable. */
export async function summaryCountsOf(db: Queryable, scanId: string): Promise<SummaryCounts | null> {
  const report = await buildScanReport(db, scanId, 'en')
  if (!report) return null
  const tests = report.counts.tests ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  return {
    open: { ...report.counts.open },
    new_open: { ...report.counts.new_open },
    tests: SEVERITIES.reduce((n, sev) => n + tests[sev], 0),
    secrets: report.counts.secrets,
  }
}
