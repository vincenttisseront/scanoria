// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T5 (1.6.16) : tests de l'API d'une application en ligne (module schemathesis).
// Chemins et noms viennent de l'application ou du dépôt : tout est revalidé.
// Une opération qui n'a pas répondu utilement n'est jamais comptée comme testée.

import { z } from 'zod'

/** ready : prévue mais pas appelée (test arrêté, limite atteinte) ; write, action : écartées en lecture seule. */
export const API_STATES = ['tested', 'auth', 'refused', 'unanswered', 'ready', 'unreadable', 'action', 'write'] as const
export type ApiState = (typeof API_STATES)[number]
export const API_FAILURES = ['server-error', 'auth-not-enforced', 'invalid-accepted', 'response-mismatch', 'undocumented-status', 'content-type'] as const

// eslint-disable-next-line no-control-regex
const HIDDEN = /[\u0000-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/
const text = (max: number) => z.string().max(max).transform(v => v.replace(new RegExp(HIDDEN, 'g'), ''))
const count = z.number().int().min(0).max(1_000_000)

const report = z.object({
  source: z.object({ kind: z.enum(['online', 'repo']), path: text(300) }).nullable(),
  served: z.boolean().nullable(), mode: z.enum(['read-only', 'full']), complete: z.boolean(), total: count,
  states: z.object({ tested: count, auth: count, refused: count, unanswered: count, ready: count, unreadable: count, action: count, write: count }),
  items: z.array(z.object({ method: z.string().regex(/^[A-Za-z]{1,10}$/), path: text(300), state: z.enum(API_STATES), failures: z.array(z.enum(API_FAILURES)).max(6) })).max(200),
  graphql: z.object({ path: text(300), introspection: z.boolean(), tested: z.boolean() }).nullable(),
})
export type ApiReport = z.infer<typeof report>
export type ApiOperation = ApiReport['items'][number]

/** Lecture du relevé ; null si ce n'en est pas un. */
export function parseApi(v: unknown): ApiReport | null {
  const r = report.safeParse(v)
  return r.success ? r.data : null
}
