// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// W18 (1.3.6, docs/VEILLE.md), résumé de veille hebdomadaire
// (summarize-veille) : à partir des faits de la semaine calculés SANS IA
// (veille/digest.ts), l'IA rédige un titre, un résumé et au plus cinq
// actions conseillées. Marqué « proposé par IA » partout où il est montré
// (page Veille, notification veille.weekly, rapport mensuel I20) ; jamais une
// décision : rien n'entre dans un verdict ni ne change un statut.
//
// Sujet « digest » (identifiant = veille_digests.id), sans projet. L'entrée
// est recalculée pour la semaine de la ligne au moment de l'envoi : nombres,
// identifiants et titres d'avis (textes publics), composants et noms de
// projets, SANS les projets « aucun envoi à l'IA » ; jamais de code, de
// chemin ni de message d'outil. Les
// identifiants d'avis cités par la sortie sont limités à ceux de l'entrée.

import { z } from 'zod'
import { sanitizeText } from '../sanitize'
import { text, UUID_RE, type TaskDefinition } from '../task-kit'
import { aiInputOf, type DigestAiInput, type DigestData } from '../../veille/digest-input'
import { buildDigestData } from '../../veille/digest-facts'

export const DigestSummaryOutput = z.strictObject({
  headline: z.string().min(1).max(300),
  week_summary: z.string().min(1).max(1500),
  // Le schéma envoyé à Ollama en demande 5 au plus ; un modèle qui en rend davantage n'est pas rejeté : les 5 premières sont gardées.
  actions: z.array(z.string().min(1).max(300)).max(10),
})
export type DigestSummaryOutput = z.infer<typeof DigestSummaryOutput>

const ADVISORY_RE = /\b(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|EUVD-\d{4}-\d{1,8}|MAL-\d{4}-\d{1,8}|CERTFR-\d{4}-(?:AVI|ALE)-\d{1,4})\b/gi

/** Identifiants d'avis inventés (absents de l'entrée) : remplacés par « [?] ». */
function keepKnownIds(s: string, known: Set<string>): string {
  return s.replace(ADVISORY_RE, m => (known.has(m.toUpperCase()) ? m : '[?]'))
}

export const summarizeVeille: TaskDefinition<DigestAiInput, DigestSummaryOutput> = {
  kind: 'summarize-veille',
  subjectType: 'digest',
  projectScoped: false,
  timeoutMs: 180_000,
  async load(db, ctx) {
    if (!UUID_RE.test(ctx.subjectId)) return null
    const { rows } = await db.query<{ week: string, period_start: Date, period_end: Date, data: DigestData | null }>(
      `SELECT week, period_start, period_end, data FROM veille_digests WHERE id = $1`, [ctx.subjectId])
    const r = rows[0]
    if (!r) return null
    // Vue recalculée au moment de l'envoi : un projet passé en « aucun envoi à l'IA » depuis lundi n'y figure plus.
    const stale = Array.isArray(r.data?.facts?.stale_sources) ? r.data.facts.stale_sources.filter((x): x is string => typeof x === 'string') : []
    return aiInputOf(await buildDigestData(db, r.period_start, r.period_end, r.week, { aiOnly: true, staleSources: stale }))
  },
  instruction: locale => locale === 'fr'
    ? 'Résume la semaine de veille vulnérabilités à partir de ces faits seulement, sans rien inventer et sans rien décider : headline (une phrase), week_summary (ce qui a changé pour nos projets : avis apparus et leur risque, alertes immédiates, corrigés, haut risque encore ouvert, bases trop anciennes ; cite les avis par leur identifiant), actions (au plus 5 actions concrètes, les plus urgentes d\'abord, par exemple mettre à jour un composant ou rafraîchir une base). Une semaine calme se dit en une phrase.'
    : 'Summarise the vulnerability-watch week from these facts only, without inventing or deciding anything: headline (one sentence), week_summary (what changed for our projects: new advisories and their risk, immediate alerts, fixed, high risk still open, databases too old; cite advisories by their identifier), actions (at most 5 concrete actions, most urgent first, for example upgrade a component or refresh a database). A quiet week is said in one sentence.',
  jsonSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['headline', 'week_summary', 'actions'],
    properties: { headline: text(300), week_summary: text(1500), actions: { type: 'array', maxItems: 5, items: text(300) } },
  },
  output: DigestSummaryOutput,
  finalize: (out, input) => {
    const known = new Set(input.top.map(a => a.key.toUpperCase()))
    const clean = (s: string, max: number) => sanitizeText(keepKnownIds(s, known), max)
    return {
      headline: clean(out.headline, 300),
      week_summary: clean(out.week_summary, 1500),
      actions: out.actions.map(a => clean(a, 300)).filter(Boolean).slice(0, 5),
    }
  },
}
