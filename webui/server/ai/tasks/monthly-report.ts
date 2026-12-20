// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I20, rapport mensuel commenté (comment-monthly-report, 0.9 chantier A) :
// analyse rédigée des tendances du mois : projets qui se dégradent, dette qui
// vieillit, délais de correction, points d'attention. Marquée « proposé par
// IA » dans le PDF ; sans connecteur, le rapport est complet sans elle.
//
// Sujet « report » (identifiant = monthly_reports.id). L'entrée est la vue IA
// des AGRÉGATS seulement (monthly.ts, aiInputOf) : nombres, noms de projets,
// de modules et types de trou de couverture ; jamais de code, de chemin ni de
// message de résultat. La vue globale exclut les projets « aucun envoi à
// l'IA » ; le rapport d'un tel projet n'est jamais commenté. Tâche transverse
// (projectScoped false) : elle ne lit que cette ligne de monthly_reports.

import { z } from 'zod'
import { sanitizeText } from '../sanitize'
import { text, UUID_RE, type TaskDefinition } from '../task-kit'
import { aiInputOf, buildMonthlyData, type MonthlyAiInput } from '../../reports/monthly'

export const MonthlyCommentOutput = z.strictObject({
  headline: z.string().min(1).max(300),
  trends: z.string().min(1).max(1500),
  attention: z.array(z.string().min(1).max(300)).max(5),
})
export type MonthlyCommentOutput = z.infer<typeof MonthlyCommentOutput>

export const commentMonthlyReport: TaskDefinition<MonthlyAiInput, MonthlyCommentOutput> = {
  kind: 'comment-monthly-report',
  subjectType: 'report',
  projectScoped: false,
  timeoutMs: 180_000,
  async load(db, ctx) {
    if (!UUID_RE.test(ctx.subjectId)) return null
    const { rows } = await db.query<{ period: string, project_id: string | null, locale: string | null, opt_out: boolean | null }>(
      `SELECT to_char(r.period, 'YYYY-MM-DD') AS period, r.project_id::text, r.data ->> 'locale' AS locale, p.ai_opt_out AS opt_out
         FROM monthly_reports r LEFT JOIN projects p ON p.id = r.project_id
        WHERE r.id = $1 AND r.data IS NOT NULL`, [ctx.subjectId])
    const row = rows[0]
    if (!row || row.opt_out) return null
    // Vue recalculée au moment de l'envoi : un projet passé en « aucun envoi à
    // l'IA » depuis la préparation du rapport n'y figure plus.
    const locale = row.locale === 'en' ? 'en' : 'fr'
    return aiInputOf(await buildMonthlyData(db, row.period, row.project_id, locale, { aiOnly: !row.project_id }))
  },
  instruction: locale => locale === 'fr'
    ? 'Commente le rapport mensuel de sécurité à partir de ces agrégats seulement, sans rien inventer et sans rien décider : headline (une phrase), trends (tendances du mois comparées au mois précédent : nouveaux, corrigés, dette ouverte et son âge, délais de correction, santé des analyses, bases, et semaines de veille si elles sont fournies : avis apparus, haut risque, alertes), attention (au plus 5 points d\'attention concrets : projets qui se dégradent, dette qui vieillit, exceptions qui expirent, trous de couverture, bases anciennes).'
    : 'Comment on the monthly security report from these aggregates only, without inventing or deciding anything: headline (one sentence), trends (trends of the month compared to the previous one: new, fixed, open debt and its age, time to fix, scan health, feeds, and watch weeks when given: new advisories, high risk, alerts), attention (at most 5 concrete points: degrading projects, ageing debt, expiring exceptions, coverage gaps, old feeds).',
  jsonSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['headline', 'trends', 'attention'],
    properties: { headline: text(300), trends: text(1500), attention: { type: 'array', maxItems: 5, items: text(300) } },
  },
  output: MonthlyCommentOutput,
  finalize: out => ({
    headline: sanitizeText(out.headline, 300),
    trends: sanitizeText(out.trends, 1500),
    attention: out.attention.map(a => sanitizeText(a, 300)).filter(Boolean).slice(0, 5),
  }),
}
