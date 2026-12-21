// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.4 (docs/VEILLE.md, W6) : déclarations « non affecté » des éditeurs (VEX
// des avis CSAF) rapprochées d'un résultat : même CVE, même type de purl quand
// le résultat le connaît, même nom (espace de noms compris, ou nom seul pour
// un paquet de système) et même version sans époque. Information seulement :
// l'appliance ne change jamais un statut d'après un éditeur. Une personne qui
// a le rôle operator peut en faire une DEMANDE d'exception (vuln + paquet,
// statut VEX not_affected), approuvée ensuite par un administrateur (F5, J15).
// Rien n'est rapproché d'un paquet malveillant (H4).

import { ECOSYSTEM_TO_PURL, OS_PURL_TYPES } from '#shared/veille'
import type { Queryable } from '../utils/db'
import type { CsafJustification } from '../intel/advisories'

/** Déclarations montrées au plus pour un résultat. */
export const MAX_VENDOR_STATEMENTS = 20

const SAFE_KEY = /^[a-z0-9][a-z0-9 .+-]{0,31}$/

/** SQL : type de purl d'une expression d'écosystème, comme purlType (shared/veille.ts). */
export function purlTypeSql(expr: string): string {
  const v = `lower(btrim(${expr}))`
  const whens = Object.entries(ECOSYSTEM_TO_PURL).map(([k, t]) => {
    if (!SAFE_KEY.test(k) || !SAFE_KEY.test(t)) throw new Error(`unexpected ecosystem ${k}`)
    return `WHEN '${k}' THEN '${t}'`
  }).join(' ')
  return `(CASE ${v} ${whens} ELSE CASE WHEN ${v} ~ '^[a-z0-9][a-z0-9.+-]{0,31}$' THEN ${v} END END)`
}

/** SQL : version comparée (vexVersion) : sans époque ni « v » initial devant un chiffre. */
export function vexVersionSql(expr: string): string {
  return `regexp_replace(regexp_replace(regexp_replace(${expr}, '^\\s+|\\s+$', '', 'g'), '^[0-9]+:', ''), '^v([0-9])', '\\1')`
}

/**
 * SQL : condition qui rapproche une déclaration `na` du résultat `f`. Jamais
 * pour un paquet malveillant (H4) : aucune déclaration d'éditeur ne s'y oppose.
 */
export function vendorMatchSql(f = 'f', na = 'na'): string {
  const os = OS_PURL_TYPES.map(t => `'${t}'`).join(', ')
  return `NOT ${f}.malicious
       AND ${na}.vuln_id = ANY (ARRAY(SELECT upper(v) FROM unnest(${f}.vuln_ids) AS v))
       AND ${na}.version = ${vexVersionSql(`${f}.package->>'version'`)}
       AND (${na}.full_name = lower(replace(${f}.package->>'name', ':', '/'))
            OR (${na}.ptype IN (${os}) AND ${na}.name = lower(${f}.package->>'name')))
       AND (${purlTypeSql(`${f}.package->>'ecosystem'`)} IS NULL OR ${na}.ptype = ${purlTypeSql(`${f}.package->>'ecosystem'`)})`
}

/** SQL : le résultat `f` a au moins une déclaration « non affecté » d'un éditeur. */
export function vendorNotAffectedSql(f = 'f'): string {
  return `EXISTS (SELECT 1 FROM csaf_not_affected na WHERE ${vendorMatchSql(f, 'na')})`
}

export interface VendorStatement {
  vuln_id: string
  publisher: string
  doc_id: string
  title: string
  url: string
  released_on: string
  purl: string
  justification: CsafJustification | null
  /** Une demande ou une exception en cours couvre déjà cette CVE pour ce paquet. */
  requested: boolean
}

const EXCEPTION_SQL = `EXISTS (SELECT 1 FROM exceptions e
        WHERE e.project_id = f.project_id AND e.kind = 'vuln' AND upper(e.target->>'vuln_id') = na.vuln_id
          AND (e.target->>'package') IS NOT DISTINCT FROM left(f.package->>'name', 255)
          AND e.status IN ('requested', 'approved') AND e.revoked_at IS NULL AND e.expires_on >= current_date)`

/**
 * Déclarations des éditeurs qui couvrent le résultat (les plus récentes d'abord) ;
 * [] s'il n'a pas de paquet versionné. `pick` : la seule déclaration d'une CVE et
 * d'un avis, quelle que soit sa place dans la liste.
 */
export async function vendorStatements(db: Queryable, findingId: string, pick?: { vuln_id: string, url: string },
  limit = MAX_VENDOR_STATEMENTS): Promise<VendorStatement[]> {
  const params: unknown[] = [findingId]
  let where = ''
  if (pick) {
    params.push(pick.vuln_id, pick.url)
    where = ' AND na.vuln_id = $2 AND na.url = $3'
  }
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const r = await db.query<VendorStatement>(
    `SELECT na.vuln_id, d.publisher, d.doc_id, d.title, d.url, to_char(d.released_on, 'YYYY-MM-DD') AS released_on,
            na.purl, na.justification, ${EXCEPTION_SQL} AS requested
       FROM findings f
       JOIN csaf_not_affected na ON ${vendorMatchSql('f', 'na')}
       JOIN csaf_documents d ON d.url = na.url
      WHERE f.id = $1 AND f.package->>'name' IS NOT NULL AND f.package->>'version' IS NOT NULL${where}
      ORDER BY d.released_on DESC, d.url, na.vuln_id, na.purl LIMIT ${Math.max(1, Math.min(limit, 100))}`,
    params)
  return r.rows
}
