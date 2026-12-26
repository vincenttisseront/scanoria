// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T10 (1.6.17) : failles exploitées signalées par la veille, vérifiées sur une
// application en ligne (module nuclei, scan-tools/dast/watched_cves.py). Aucun
// état ne veut dire « saine » : au mieux, rien n'a été vu par ce modèle.

import { z } from 'zod'

export const CVE_ID_RE = /^CVE-\d{4}-\d{4,12}$/
export const MAX_CHECK_CVES = 50
export const CVE_STATES = ['found', 'no-match', 'hidden', 'unsafe', 'no-template', 'not-tested'] as const
export type CveState = (typeof CVE_STATES)[number]
/** Pourquoi aucun contrôle n'est parti. */
export const CVE_HOLDS = ['no-module', 'no-template', 'monitoring-off', 'refused'] as const
export type CveHold = (typeof CVE_HOLDS)[number]

const cve = z.string().regex(CVE_ID_RE)
const report = z.object({
  only: z.boolean(),
  items: z.array(z.object({
    cve, state: z.enum(CVE_STATES), templates: z.array(z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$/)).max(5),
  })).min(1).max(MAX_CHECK_CVES),
})
export type CvesReport = z.infer<typeof report>

export function parseCves(raw: unknown): CvesReport | null {
  const r = report.safeParse(raw)
  return r.success ? r.data : null
}

/** Une faille de la veille, et ce que l'application en ligne en a montré. */
export interface CveCheck {
  cve: string
  reasons: string[]
  created_at: string
  /** Composant touché dans le code ; null si le résultat n'est plus ouvert. */
  component: string | null
  /** Le résultat est encore ouvert dans le code du projet. */
  open: boolean
  /** waiting : aucun contrôle parti (hold dit pourquoi, null : départ dans la minute) ; running : en cours. */
  state: CveState | 'waiting' | 'running'
  hold: CveHold | null
  templates: string[]
  /** Test qui a donné cet état. */
  scan: { id: string, number: number, at: string } | null
}
