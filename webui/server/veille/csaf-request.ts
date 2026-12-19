// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.4 (docs/VEILLE.md, W6) : demande d'exception d'après une déclaration
// « non affecté » d'un éditeur (csaf.ts). Une demande seulement : elle suit le
// circuit F5 / J15 et n'est approuvée que par un administrateur.

import type { Queryable } from '../utils/db'
import { isoDay, requestException, type ExceptionRow } from '../findings/exceptions'
import { IMPORT_DEFAULT_DAYS } from '../vex/vex'
import type { CsafJustification } from '../intel/advisories'
import { vendorStatements, type VendorStatement } from './csaf'

export class VendorVexError extends Error {
  constructor(public readonly code: 'E_NOT_FOUND' | 'E_EXISTS') {
    super(code)
  }
}

const JUSTIFICATION_TEXT: Record<CsafJustification, string> = {
  component_not_present: 'composant absent',
  vulnerable_code_not_present: 'code vulnérable absent',
  vulnerable_code_cannot_be_controlled_by_adversary: 'code vulnérable hors de portée d’un attaquant',
  vulnerable_code_not_in_execute_path: 'code vulnérable jamais exécuté',
  inline_mitigations_already_exist: 'atténuation déjà en place',
}

/** Motif de la demande : éditeur, document, produit, justification, adresse de l'avis. */
export function vendorReason(s: Pick<VendorStatement, 'publisher' | 'doc_id' | 'purl' | 'justification' | 'url'>): string {
  const just = s.justification ? `[${s.justification}] ` : ''
  const why = s.justification ? ` (${JUSTIFICATION_TEXT[s.justification]})` : ''
  return `${just}Déclaration « non affecté » de l’éditeur ${s.publisher} (${s.doc_id}) pour ${s.purl}${why} : ${s.url}`.slice(0, 2000)
}

/**
 * Demande d'exception d'après une déclaration d'éditeur, par une personne
 * (operator au moins) : cible vuln + paquet du résultat, statut VEX
 * not_affected, échéance de 90 jours. À appeler dans une transaction.
 */
export async function requestFromVendor(db: Queryable, findingId: string, pick: { vuln_id: string, url: string },
  user: { id: number, username: string }, today = isoDay()): Promise<ExceptionRow> {
  const f = await db.query<{ project_id: string, name: string, scan_id: string | null }>(
    `SELECT project_id::text, left(package->>'name', 255) AS name, last_scan_id::text AS scan_id FROM findings WHERE id = $1 FOR UPDATE`, [findingId])
  if (!f.rows[0]?.name) throw new VendorVexError('E_NOT_FOUND')
  const s = (await vendorStatements(db, findingId, { vuln_id: pick.vuln_id.toUpperCase(), url: pick.url }))[0]
  if (!s) throw new VendorVexError('E_NOT_FOUND')
  if (s.requested) throw new VendorVexError('E_EXISTS')
  // H4 (MAL-) et verrous G8 : refusés par requestException (ExceptionError).
  return requestException(db, {
    project_id: f.rows[0].project_id, kind: 'vuln', target: { vuln_id: s.vuln_id, package: f.rows[0].name },
    reason: vendorReason(s), expires_on: isoDay(IMPORT_DEFAULT_DAYS, new Date(`${today}T00:00:00Z`)), requested_via: 'tool-import',
    requester_label: user.username, requester_is_human: true, requester_user_id: user.id, commit_authors: [], vex_status: 'not_affected',
    // J15 : l'auteur du commit analysé (analyse de PR) ne pourra pas approuver la demande.
    ...(f.rows[0].scan_id ? { scan_id: f.rows[0].scan_id } : {}),
  }, today)
}
