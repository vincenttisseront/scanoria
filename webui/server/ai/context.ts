// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contexte joint à une tâche IA par l'appelant (ai_tasks.context, migration
// 006) : aujourd'hui, les extraits de journal d'une analyse en échec (I15).
// Le service scanoria-ai n'a aucun accès aux fichiers de la console ; c'est
// la file d'analyses (utilisateur scanoria) qui lit les journaux et passe ici
// une fin de journal, masquée (règle IA) et bornée, puis enqueueAiTask la
// revalide et la masque de nouveau avant de l'enregistrer.

import { z } from 'zod'
import { MODULE_ID_RE } from '#shared/schemas'
import { redactText } from './redact'
import { boundContext, MAX_EXCERPT_CHARS, ReachContext } from './reach-context'
import { boundApplianceContext, type ApplianceContext } from './appliance-context'
import { boundNlContext, type NlContext } from './tasks/nl-search'
import { boundRulegenContext, type RulegenContext } from './tasks/rulegen'
import { ASSISTANT_GLOBAL_KIND, ASSISTANT_PROJECT_KIND, boundAssistantInput, type AssistantInput } from './tasks/assistant'
import { boundFixContext, type FixContext } from './tasks/propose-fix'
import { boundAssessContext, type AssessContext } from './tasks/assess-remediation'
import { boundSummaryContext, type SummaryCounts } from './summary-context'

/** Taille maximale de tous les extraits réunis (octets UTF-8). */
export const MAX_CONTEXT_BYTES = 16_384
const MAX_LOGS = 8

export const AiLogContext = z.strictObject({
  logs: z.array(z.strictObject({
    module: z.string().regex(MODULE_ID_RE),
    excerpt: z.string().max(MAX_CONTEXT_BYTES),
  })).max(MAX_LOGS),
})
export type AiLogContext = z.infer<typeof AiLogContext>

/** Garde la fin d'un texte dans une limite en octets, sur une frontière de ligne si possible. */
export function tailBytes(text: string, maxBytes: number): string {
  const buf = Buffer.from(text, 'utf8')
  if (buf.length <= maxBytes) return text
  let tail = buf.subarray(buf.length - maxBytes).toString('utf8').replace(/^�+/, '')
  const nl = tail.indexOf('\n')
  if (nl >= 0 && nl < tail.length - 1) tail = tail.slice(nl + 1)
  return `…\n${tail}`
}

/**
 * Contexte d'un diagnostic (I15) à partir des journaux bruts des modules en
 * échec : chaque extrait est masqué puis réduit à sa fin, le tout tient dans
 * MAX_CONTEXT_BYTES. À appeler par la file d'analyses avant enqueueAiTask.
 */
export function aiLogContext(entries: { module: string, log: string }[]): AiLogContext {
  const valid = entries.filter(e => MODULE_ID_RE.test(e.module) && e.log).slice(0, MAX_LOGS)
  const each = valid.length ? Math.floor(MAX_CONTEXT_BYTES / valid.length) - 64 : 0
  return {
    logs: valid.map(e => ({
      module: e.module,
      // Masqué avant découpe (aucun secret coupé en deux et donc méconnu), puis à nouveau après.
      excerpt: redactText(tailBytes(redactText(e.log.slice(-200_000)).text, each)).text.slice(0, MAX_CONTEXT_BYTES),
    })),
  }
}

/** Tâches qui reçoivent un contexte joint ; assess-reachability n'existe pas sans lui (I11). */
export const CONTEXT_KINDS = ['diagnose-scan', 'assess-reachability', 'diagnose-appliance', 'nl-search', 'generate-rule',
  // 0.9 (C) : I4 et I13 n'existent pas sans l'extrait ou les montées de version joints par la console.
  'propose-fix', 'assess-remediation',
  // 0.9 (E) : I21, contexte de l'assistant construit par la console.
  ASSISTANT_PROJECT_KIND, ASSISTANT_GLOBAL_KIND,
  // 1.1.11 : I5 reçoit les comptes exacts du rapport (facultatifs).
  'summarize-scan'] as const
/** I16 (0.6) : diagnose-appliance n'existe pas non plus sans le contexte joint par la console. */
export const CONTEXT_REQUIRED = ['assess-reachability', 'diagnose-appliance', 'nl-search', 'generate-rule', 'propose-fix', 'assess-remediation', ASSISTANT_PROJECT_KIND, ASSISTANT_GLOBAL_KIND] as const

/** I11 : emplacements de l'index revalidés, extraits remasqués, 16 Ko au plus. */
export function sanitizeReachContext(context: unknown): ReachContext | null {
  const parsed = ReachContext.safeParse(context)
  if (!parsed.success) return null
  return boundContext({
    ...parsed.data,
    symbols: parsed.data.symbols.map(s => redactText(s).text.slice(0, 200)).filter(Boolean),
    locations: parsed.data.locations.map(l => ({
      ...l,
      path: redactText(l.path).text.slice(0, 512) || '-',
      module: redactText(l.module).text.slice(0, 300) || '-',
      symbol: redactText(l.symbol).text.slice(0, 200),
      excerpt: redactText(l.excerpt).text.slice(0, MAX_EXCERPT_CHARS),
    })),
  })
}

/**
 * Clé de comparaison de deux contextes pour le dédoublonnage des précalculs.
 * I11 : seules les preuves comptent (emplacements, symboles, index tronqué ou
 * non, langages) ; le nombre de fichiers du dépôt change à chaque commit qui
 * ajoute un fichier et ne doit pas refaire l'évaluation de toutes les
 * vulnérabilités du projet à chaque analyse.
 */
export function contextDedupKey(kind: string, context: unknown): string {
  let c = context
  if (kind === 'assess-reachability' && c && typeof c === 'object') {
    const index = (c as { index?: unknown }).index
    if (index && typeof index === 'object') {
      const rest = { ...(index as Record<string, unknown>) }
      delete rest.files
      c = { ...c, index: rest }
    }
  }
  return JSON.stringify(canonical(c ?? null))
}

/** Clés triées récursivement : jsonb ne garde pas l'ordre des clés du contexte déposé. */
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical)
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>
    return Object.fromEntries(Object.keys(o).sort((a, b) => a.localeCompare(b)).map(k => [k, canonical(o[k])]))
  }
  return v
}

/** Contexte accepté par enqueueAiTask : revalidé, remasqué, borné ; null sinon. */
export function sanitizeContext(kind: string, context: unknown): AiLogContext | ReachContext | ApplianceContext | NlContext | RulegenContext | FixContext | AssessContext | AssistantInput | SummaryCounts | null {
  if (context === undefined || context === null) return null
  if (kind === 'summarize-scan') return boundSummaryContext(context)
  if (kind === 'propose-fix') return boundFixContext(context)
  if (kind === 'assess-remediation') return boundAssessContext(context)
  // I8 et I12 (0.7) : phrase, vocabulaire et exemples remasqués et bornés.
  if (kind === 'nl-search') return boundNlContext(context)
  if (kind === 'generate-rule') return boundRulegenContext(context)
  // I21 (0.9) : question, historique et sources de l'assistant remasqués et bornés.
  if (kind === ASSISTANT_PROJECT_KIND || kind === ASSISTANT_GLOBAL_KIND) return boundAssistantInput(context, { global: kind === ASSISTANT_GLOBAL_KIND })
  if (kind === 'assess-reachability') return sanitizeReachContext(context)
  if (kind === 'diagnose-appliance') return boundApplianceContext(context)
  if (kind !== 'diagnose-scan') return null
  const parsed = AiLogContext.safeParse(context)
  if (!parsed.success) return null
  const out = aiLogContext(parsed.data.logs.map(l => ({ module: l.module, log: l.excerpt })))
  return Buffer.byteLength(JSON.stringify(out), 'utf8') <= MAX_CONTEXT_BYTES * 1.5 ? out : null
}
