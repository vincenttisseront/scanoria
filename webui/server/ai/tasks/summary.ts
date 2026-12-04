// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I5, résumé d'analyse (summarize-scan) : quelques lignes en tête de la page
// d'analyse : ce qui a changé, les trois priorités, ce qui bloque, ce qui n'a
// pas été couvert (G15). Demandé par la file d'analyses après le verdict,
// comme explain-verdict.
//
// Les priorités sont choisies par le modèle parmi des candidats numérotés ;
// les identifiants et les liens sont reconstruits ici, jamais recopiés de la
// sortie du modèle. Rien n'est lu hors du projet de l'analyse.

import { z } from 'zod'
import { VerdictDetails } from '#shared/analysis'
import { redactText } from '../redact'
import { sanitizeText } from '../sanitize'
import { text, UUID_RE, type TaskDefinition } from '../task-kit'
import { SummaryCounts } from '../summary-context'
import { declassableInTests } from '#shared/test-paths'

const MAX_CANDIDATES = 10
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
const SEVERITY_ORDER = `CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`

export interface SummaryCandidate {
  ref: number
  tool: string
  rule_id: string
  severity: string
  title: string
  path: string | null
  line: number | null
  malicious: boolean
  secret: boolean
}

export interface SummaryInput {
  scan_number: number
  ref: string
  status: string
  verdict: string | null
  blocking_reasons: { code: string, count: number, module: string | null }[]
  /**
   * 1.1.11 : comptes exacts du rapport de l'analyse (vue consolidée, un problème
   * vu par plusieurs outils compte une fois, tests déclassés à part) : le résumé
   * ne peut citer que ces chiffres (accept).
   */
  new_by_severity: Record<string, number>
  open_by_severity?: Record<string, number>
  fixed_count: number
  open_count: number
  /** Résultats déclassés car dans les tests (hors verdict). */
  tests_downgraded?: number
  /** Secrets possibles signalés par les modules de secrets. */
  secrets?: number
  candidates: SummaryCandidate[]
  not_covered: { kind: string, detail: string }[]
  failed_modules: { module: string, status: string }[]
  /** Hors invite : identifiants des candidats, pour reconstruire les liens. */
  _ids?: string[]
  _scan_id?: string
}

export const SummaryOutput = z.strictObject({
  headline: z.string().min(1).max(300),
  changes: z.string().min(1).max(800),
  priorities: z.array(z.strictObject({
    ref: z.int().min(1).max(MAX_CANDIDATES),
    why: z.string().min(1).max(300),
    finding_id: z.string().optional(),
    link: z.string().optional(),
    severity: z.string().optional(),
  })).max(3),
  blocking: z.string().min(1).max(400),
  not_covered: z.string().min(1).max(400),
})
export type SummaryOutput = z.infer<typeof SummaryOutput>

function describeGap(g: Record<string, unknown>): { kind: string, detail: string } | null {
  const kind = typeof g.kind === 'string' ? g.kind.slice(0, 40) : null
  if (!kind) return null
  const parts = ['language', 'module', 'category', 'manifest', 'reason', 'code', 'count']
    .filter(k => g[k] !== undefined && g[k] !== null)
    // 1.1.12 : la raison d'une sortie rejetée (chemin, champ en cause) garde sa fin.
    .map(k => `${k}=${String(g[k]).slice(0, k === 'reason' ? 300 : 120)}`)
  return { kind, detail: redactText(parts.join(' ')).text }
}

export const summarizeScan: TaskDefinition<SummaryInput, SummaryOutput> = {
  kind: 'summarize-scan',
  subjectType: 'scan',
  timeoutMs: 120_000,
  async load(db, ctx) {
    if (!ctx.projectId || !UUID_RE.test(ctx.subjectId)) return null
    const { rows } = await db.query<{ number: number, ref: string, status: string, verdict: string | null, verdict_details: unknown, coverage: unknown }>(
      `SELECT number, ref, status, verdict, verdict_details, coverage FROM scans
        WHERE id = $1 AND project_id = $2 AND status IN ('done', 'error')`,
      [ctx.subjectId, ctx.projectId],
    )
    const scan = rows[0]
    if (!scan) return null
    const details = VerdictDetails.safeParse(scan.verdict_details)
    // 1.1.11 : comptes du rapport de l'analyse, joints par la file d'analyses (contexte) :
    // un problème vu par osv-scanner et Trivy dans deux fichiers ne compte qu'une fois,
    // les tests déclassés sont à part. Sans contexte (demande depuis la console), lignes brutes.
    const anchored = SummaryCounts.safeParse(ctx.context)
    const raw = anchored.success
      ? null
      : await db.query<{ severity: string, n: number, open: number }>(
          `SELECT f.severity, count(*) FILTER (WHERE sf.is_new)::int AS n,
                count(*) FILTER (WHERE f.status NOT IN ('fixed', 'false-positive'))::int AS open
           FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
          WHERE sf.scan_id = $1 AND f.project_id = $2 GROUP BY f.severity`,
          [ctx.subjectId, ctx.projectId],
        )
    const totals = await db.query<{ fixed: number }>(
      `SELECT (SELECT count(*)::int FROM findings x
                WHERE x.project_id = $2 AND x.status = 'fixed' AND x.status_at >= (SELECT queued_at FROM scans WHERE id = $1)
                  AND NOT EXISTS (SELECT 1 FROM scan_findings y WHERE y.scan_id = $1 AND y.finding_id = x.id)) AS fixed`,
      [ctx.subjectId, ctx.projectId],
    )
    const candRows = await db.query<{ id: string, tool: string, rule_id: string, severity: string, title: string, path: string | null, start_line: number | null, malicious: boolean, category: string, secret_type: string | null }>(
      `SELECT f.id, f.tool, f.rule_id, f.severity, f.title, f.path, f.start_line, f.malicious, f.category, f.secret_type
         FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
        WHERE sf.scan_id = $1 AND sf.is_new AND f.project_id = $2 AND f.status IN ('new', 'confirmed')
        ORDER BY f.malicious DESC, ${SEVERITY_ORDER}, (f.category = 'secrets') DESC, f.id
        LIMIT ${MAX_CANDIDATES * 5}`,
      [ctx.subjectId, ctx.projectId],
    )
    // Les résultats déclassés des tests ne sont pas des priorités (ils sont hors verdict).
    // Règle lue telle qu'enregistrée : un verdict d'avant la 1.1.11 ne déclassait rien (comme le rapport).
    const declass = (scan.verdict_details as { rules?: { count_test_paths?: unknown } } | null)?.rules?.count_test_paths === false
    const cand = { rows: candRows.rows.filter(r => !(declass && declassableInTests(r))).slice(0, MAX_CANDIDATES) }
    const modules = await db.query<{ module_id: string, status: string }>(
      `SELECT module_id, status FROM scan_modules WHERE scan_id = $1 AND status NOT IN ('ok', 'skipped', 'pending', 'running') ORDER BY module_id`,
      [ctx.subjectId],
    )
    const gaps = scan.coverage && typeof scan.coverage === 'object' && Array.isArray((scan.coverage as { gaps?: unknown }).gaps)
      ? ((scan.coverage as { gaps: unknown[] }).gaps).filter((g): g is Record<string, unknown> => !!g && typeof g === 'object').map(describeGap).filter(g => g !== null).slice(0, 15)
      : []
    const rawBy = (k: 'n' | 'open', sev: string) => raw?.rows.find(r => r.severity === sev)?.[k] ?? 0
    const newBy: Record<string, number> = Object.fromEntries(SEVERITIES.map(s => [s, anchored.success ? anchored.data.new_open[s] : rawBy('n', s)]))
    const openBy: Record<string, number> = Object.fromEntries(SEVERITIES.map(s => [s, anchored.success ? anchored.data.open[s] : rawBy('open', s)]))
    return {
      scan_number: scan.number,
      ref: scan.ref.slice(0, 255),
      status: scan.status,
      verdict: scan.verdict,
      blocking_reasons: details.success
        ? details.data.reasons.filter(r => r.blocking).slice(0, 10).map(r => ({ code: r.code, count: r.count, module: r.module }))
        : [],
      new_by_severity: newBy,
      open_by_severity: openBy,
      fixed_count: totals.rows[0]?.fixed ?? 0,
      open_count: SEVERITIES.reduce((n, s) => n + openBy[s]!, 0),
      ...(anchored.success ? { tests_downgraded: anchored.data.tests, secrets: anchored.data.secrets } : {}),
      candidates: cand.rows.map((r, i) => ({
        ref: i + 1,
        tool: r.tool.slice(0, 100),
        rule_id: r.rule_id.slice(0, 255),
        severity: r.severity,
        title: redactText(r.title.slice(0, 300)).text,
        path: r.path ? r.path.slice(0, 300) : null,
        line: r.start_line,
        malicious: r.malicious,
        secret: r.category === 'secrets',
      })),
      not_covered: gaps,
      failed_modules: modules.rows.map(m => ({ module: m.module_id, status: m.status })),
      _ids: cand.rows.map(r => r.id),
      _scan_id: ctx.subjectId,
    }
  },
  instruction: locale => locale === 'fr'
    ? 'Résume cette analyse pour l\'équipe, en quelques lignes : headline (une phrase), changes (ce qui a changé : nouveaux résultats par gravité selon new_by_severity, ouverts selon open_by_severity, corrigés), priorities (au plus 3 candidats à traiter en premier, par leur numéro ref, avec why), blocking (ce qui bloque le quality gate, ou « rien »), not_covered (ce qui n\'a pas été analysé, ou « tout a été couvert »). N\'invente aucun chiffre : ne cite que les nombres des données, tels quels ; tests_downgraded compte les résultats déclassés car dans les tests, hors verdict.'
    : 'Summarise this analysis for the team in a few lines: headline (one sentence), changes (what changed: new findings by severity from new_by_severity, open ones from open_by_severity, fixed ones), priorities (at most 3 candidates to handle first, by their ref number, with why), blocking (what blocks the quality gate, or "nothing"), not_covered (what was not analysed, or "everything was covered"). Do not invent any number: only quote the numbers of the data, as they are; tests_downgraded counts findings downgraded because they are in tests, left out of the verdict.',
  jsonSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['headline', 'changes', 'priorities', 'blocking', 'not_covered'],
    properties: {
      headline: text(300),
      changes: text(800),
      priorities: {
        type: 'array',
        maxItems: 3,
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['ref', 'why'],
          properties: { ref: { type: 'integer', minimum: 1, maximum: MAX_CANDIDATES }, why: text(300) },
        },
      },
      blocking: text(400),
      not_covered: text(400),
    },
  },
  output: SummaryOutput,
  // 1.1.11 : un résumé qui cite un nombre absent des données est rejeté (jamais affiché).
  accept: (out, input) => numbersAnchored([out.headline, out.changes, out.blocking, out.not_covered, ...out.priorities.map(p => p.why)].join(' '), input),
  finalize(out, input) {
    const ids = input._ids ?? []
    const seen = new Set<number>()
    const priorities = out.priorities
      .filter(p => p.ref >= 1 && p.ref <= input.candidates.length && !seen.has(p.ref) && seen.add(p.ref))
      .map((p) => {
        const c = input.candidates[p.ref - 1]!
        const id = ids[p.ref - 1]
        return {
          ref: p.ref,
          why: sanitizeText(p.why, 300),
          // Le titre du résultat n'est pas recopié : la page l'affiche depuis la base (donnée, pas sortie IA).
          severity: c.severity,
          ...(id && input._scan_id ? { finding_id: id, link: `/findings?scan=${input._scan_id}&ids=${id}` } : {}),
        }
      })
    return {
      headline: sanitizeText(out.headline, 300),
      changes: sanitizeText(out.changes, 800),
      priorities,
      blocking: sanitizeText(out.blocking, 400),
      not_covered: sanitizeText(out.not_covered, 400),
    }
  },
}

/** Tous les nombres entiers des données envoyées au modèle (hors identifiants internes). */
function inputNumbers(input: SummaryInput): Set<number> {
  const out = new Set<number>([0, 1, 2, 3])
  const visit = (v: unknown, depth: number) => {
    if (depth > 6) return
    // Champs numériques seulement : un chiffre d'un titre ou d'un identifiant n'est pas un compte.
    if (typeof v === 'number' && Number.isInteger(v)) out.add(v)
    else if (Array.isArray(v)) for (const x of v) visit(x, depth + 1)
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) if (!k.startsWith('_')) visit(x, depth + 1)
  }
  visit(input, 0)
  // Sommes usuelles : total des nouveaux, des ouverts, critiques + élevés.
  for (const by of [input.new_by_severity, input.open_by_severity ?? {}]) {
    const v = (s: string) => by[s] ?? 0
    out.add(SEVERITIES.reduce((n, s) => n + v(s), 0))
    out.add(v('critical') + v('high'))
  }
  return out
}

/**
 * 1.1.11 : chaque nombre cité par le résumé figure dans les données (« 9 661 »
 * avec espace insécable compris) ; un nombre collé à un identifiant (v1.2, CVE-2026-1,
 * B105, :42) n'est pas un compte et n'est pas contrôlé.
 */
export function numbersAnchored(text: string, input: SummaryInput): boolean {
  const allowed = inputNumbers(input)
  // Dates (« 4 décembre 2026 », 2026-12-04) et années : pas des comptes.
  const plain = text
    .replace(/\b\d{1,2}(?:er)?\s+(?:janv\w*|f[ée]v\w*|mars|avr\w*|mai|juin|juil\w*|ao[uû]t|sept\w*|oct\w*|nov\w*|d[ée]c\w*|jan\w*|feb\w*|march|apr\w*|may|june|july|aug\w*|sep\w*|oct\w*|nov\w*|dec\w*)\.?(?:\s+\d{4})?/gi, ' ')
    .replace(/\b(?:19|20)\d{2}\b(?![.,]\d)/g, ' ')
  const re = /(?<![\w.\-/:#@])\d{1,3}(?:[ \u00a0\u202f.,]\d{3})+(?![\w.\-/:]?\d)|(?<![\w.\-/:#@])\d+(?![\w\-/:]|[.,]\d)/g
  for (const m of plain.matchAll(re)) {
    const n = Number(m[0].replace(/[ \u00a0\u202f.,]/g, ''))
    if (!allowed.has(n)) return false
  }
  return true
}
