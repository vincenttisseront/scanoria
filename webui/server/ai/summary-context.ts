// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.11 : contexte joint au résumé d'analyse (I5, summarize-scan) par la file
// d'analyses : les comptes exacts du rapport de l'analyse (vue consolidée, tests
// déclassés à part). Le résumé ne peut citer que ces chiffres. Module sans
// dépendance (lu par ai/context.ts et ai/tasks/summary.ts).

import { z } from 'zod'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

const bySeverity = z.strictObject(Object.fromEntries(SEVERITIES.map(s => [s, z.int().min(0).max(10_000_000)])) as Record<typeof SEVERITIES[number], z.ZodInt>)

/** 1.1.11 : comptes du rapport de l'analyse, joints à la tâche (ai_tasks.context) par la file d'analyses. */
export const SummaryCounts = z.strictObject({
  open: bySeverity,
  new_open: bySeverity,
  tests: z.int().min(0).max(10_000_000),
  secrets: z.int().min(0).max(10_000_000),
})
export type SummaryCounts = z.infer<typeof SummaryCounts>

/** Contexte accepté pour summarize-scan (revalidé par enqueueAiTask) ; null sinon. */
export function boundSummaryContext(context: unknown): SummaryCounts | null {
  const parsed = SummaryCounts.safeParse(context)
  return parsed.success ? parsed.data : null
}
