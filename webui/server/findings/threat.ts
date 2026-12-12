// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
/**
 * 1.3.1 (W2, W4, W7, W14) : menace réelle d'un résultat de vulnérabilité, lue
 * dans vuln_intel pour chacun de ses identifiants : enregistrement CVE (CVSS,
 * CWE, SSVC de la CISA), EUVD, exploits publics (métadonnées seulement), EPSS
 * et KEV ; maturité d'exploitation et indice de menace expliqué, avec le
 * chemin critique (P1) de la dernière analyse. Lecture seule ; les sources
 * consultées sont listées, pour qu'une maturité 0 sans source ne passe jamais
 * pour « aucun exploit » (G15).
 */
import { threatIndex, type ThreatFactor } from '#shared/threat'
import type { Queryable } from '../utils/db'
import { intelJoin } from '../intel/lookup'
import { intelStatus } from '../intel/import'
import { watchStatus } from '../intel/watch'

export const MAX_THREAT_IDS = 20

export interface ThreatVuln {
  vuln_id: string
  epss: number | null
  kev: boolean
  kev_added: string | null
  cvelist: Record<string, unknown> | null
  euvd: Record<string, unknown> | null
  exploitdb: Record<string, unknown> | null
  metasploit: Record<string, unknown> | null
  nuclei: Record<string, unknown> | null
}

export interface FindingThreat {
  maturity: number | null
  exploited: boolean
  criticality: number | null
  threat: { score: number, factors: ThreatFactor[] } | null
  vulns: ThreatVuln[]
  /** Plus de MAX_THREAT_IDS identifiants : seuls les premiers sont détaillés (maturité et indice les comptent tous). */
  truncated: boolean
  /** Sources de veille importées (date) ; absentes : jamais importées. */
  sources: { id: string, imported_at: string | null }[]
}

/** null si le résultat n'existe pas. */
export async function findingThreat(db: Queryable, findingId: string): Promise<FindingThreat | null> {
  const f = await db.query<{ maturity: number | null, exploited: boolean, automatable: boolean, total_impact: boolean, epss: number | null, criticality: number | null, ids: string[], total: number }>(
    `SELECT intel.maturity, intel.exploited, intel.automatable, intel.total_impact,
            round(intel.epss::numeric, 6)::float8 AS epss, fc.score AS criticality,
            ARRAY(SELECT DISTINCT upper(v) FROM unnest(f.vuln_ids) AS v ORDER BY 1 LIMIT ${MAX_THREAT_IDS}) AS ids,
            (SELECT count(DISTINCT upper(v)) FROM unnest(f.vuln_ids) AS v)::int AS total
       FROM findings f ${intelJoin('f')}
       LEFT JOIN finding_criticality fc ON fc.finding_id = f.id AND fc.scan_id = f.last_scan_id
      WHERE f.id = $1`,
    [findingId],
  )
  const row = f.rows[0]
  if (!row) return null
  const vulns = row.ids.length
    ? (await db.query<ThreatVuln>(
        `SELECT vuln_id, round(epss::numeric, 6)::float8 AS epss, kev, to_char(kev_added, 'YYYY-MM-DD') AS kev_added,
                cvelist, euvd, exploitdb, metasploit, nuclei
           FROM vuln_intel WHERE vuln_id = ANY ($1::text[]) ORDER BY vuln_id`,
        [row.ids],
      )).rows
    : []
  const sources = [
    ...(await intelStatus(db)).map(s => ({ id: s.id as string, imported_at: s.imported_at })),
    ...(await watchStatus(db)).map(s => ({ id: s.id as string, imported_at: s.imported_at })),
  ]
  return {
    maturity: row.ids.length ? row.maturity : null,
    exploited: row.exploited,
    criticality: row.criticality,
    threat: row.ids.length
      ? threatIndex({ maturity: row.maturity, epss: row.epss, automatable: row.automatable, total_impact: row.total_impact, criticality: row.criticality })
      : null,
    vulns,
    truncated: row.total > row.ids.length,
    sources,
  }
}
