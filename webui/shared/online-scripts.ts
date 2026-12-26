// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T7 (1.6.13) : scripts et bibliothèques qu'une application en ligne envoie à ses
// utilisateurs (module web-scripts). Adresses et versions viennent de
// l'application : tout est revalidé. « Non reconnu » n'est jamais « sain ».

import { z } from 'zod'

export const SCRIPT_STATES = ['unread', 'partial', 'unknown', 'recognised'] as const
export type ScriptState = (typeof SCRIPT_STATES)[number]

// eslint-disable-next-line no-control-regex
const HIDDEN = /[\u0000-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/
const text = (max: number) => z.string().max(max).transform(v => v.replace(new RegExp(HIDDEN, 'g'), ''))
const count = z.number().int().min(0).max(1_000_000)
const id = z.string().regex(/^(CVE-\d{4}-\d{4,12}|GHSA(-[0-9a-z]{4}){3})$/)

const library = z.object({
  name: text(100), version: text(64), by: z.enum(['content', 'url']), third_party: z.boolean(), urls: z.array(text(500)).min(1).max(5), fixed_in: text(64).nullable(),
  vulns_total: count, vulns: z.array(z.object({ ids: z.array(id).max(12), severity: z.enum(['critical', 'high', 'medium', 'low']), summary: text(300) })).max(12),
})
const report = z.object({
  pages: count, complete: z.boolean(), libraries: z.array(library).max(60), libraries_total: count,
  scripts: z.array(z.object({ path: text(500), state: z.enum(SCRIPT_STATES) })).max(100), scripts_total: count,
  states: z.object({ unread: count, partial: count, unknown: count, recognised: count }),
  third_parties: z.array(z.object({ host: text(253), scripts: count, without_integrity: count })).max(100), third_total: count,
})
export type ScriptsReport = z.infer<typeof report>
export type ServedLibrary = ScriptsReport['libraries'][number]

/** Lecture du relevé ; null si ce n'en est pas un. */
export function parseScripts(v: unknown): ScriptsReport | null {
  const r = report.safeParse(v)
  return r.success ? r.data : null
}

/** Scripts de l'application que le test n'a pas pu lire, ou dont la lecture est restée partielle. */
export const unreadScripts = (r: ScriptsReport) => r.states.unread + r.states.partial + Math.max(0, r.scripts_total - r.states.unread - r.states.partial - r.states.unknown - r.states.recognised)
