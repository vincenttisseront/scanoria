// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T6 (1.6.15) : sessions et droits par rôle d'une application en ligne (module
// roles-check). Adresses et noms viennent de l'application : tout est revalidé.
// Une page non comparée, ou une réponse qui ne permet pas de conclure, n'est
// jamais comptée comme bien protégée.

import { z } from 'zod'
import { ACCOUNT_RIGHTS } from './online'

export const PAGE_STATES = ['open', 'public', 'different', 'unsure', 'closed'] as const
export type PageState = (typeof PAGE_STATES)[number]
export const SIGN_OUT_STATES = ['not-tested', 'unknown', 'closed', 'alive'] as const
/** Au-delà, la session annoncée est dite longue (même seuil que le module). */
export const LONG_SESSION_DAYS = 30

// eslint-disable-next-line no-control-regex
const HIDDEN = /[\u0000-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/
const text = (max: number) => z.string().max(max).transform(v => v.replace(new RegExp(HIDDEN, 'g'), ''))
const count = z.number().int().min(0).max(1_000_000)
const days = z.number().min(0).max(36_500).nullable()

const report = z.object({
  rights: z.enum(ACCOUNT_RIGHTS).nullable(), second: z.boolean(), complete: z.boolean(),
  pages: z.object({ first: count, second: count }), compared: count, shared: count, held: z.boolean().nullable(),
  items: z.array(z.object({
    path: text(300).refine(v => v.startsWith('/')), of: z.enum(['first', 'second']), state: z.enum(PAGE_STATES),
    status: z.number().int().min(100).max(599).nullable(), own: count, found: count,
  })).max(200),
  items_total: count,
  session: z.object({
    kind: z.enum(['cookie', 'token']), checked: z.boolean(), days,
    cookies: z.array(z.object({ name: text(100), secure: z.boolean(), http_only: z.boolean(), same_site: z.enum(['Strict', 'Lax', 'None']).nullable(), days })).max(12),
  }),
  signed_out: z.enum(SIGN_OUT_STATES),
})
export type RolesReport = z.infer<typeof report>
export type RolePage = RolesReport['items'][number]

/** Lecture du relevé ; null si ce n'en est pas un. */
export function parseRoles(v: unknown): RolesReport | null {
  const r = report.safeParse(v)
  return r.success ? r.data : null
}
