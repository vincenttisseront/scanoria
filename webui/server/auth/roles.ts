// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A, contrat 55) : rôles d'une identité externe, sans base ni
// réseau (chargé seul par tests/b51-identite.sh).
// - resolveRole : rôle le plus élevé parmi les groupes qui correspondent à la
//   table group_roles, ou null : aucun rôle implicite, l'utilisateur est refusé ;
// - un groupe se désigne par son DN complet ou par la valeur de son premier
//   RDN (« cn=scanoria-admins,ou=groupes,… » ou « scanoria-admins ») ; la
//   comparaison ignore la casse et les espaces autour des séparateurs ;
// - normalizeUsername : identifiant de compte de la console tiré d'un
//   identifiant d'annuaire (minuscules, caractères hors [a-z0-9._-] → « - »).

export type ExternalRole = 'viewer' | 'operator' | 'admin'

export interface GroupRole {
  group: string
  role: ExternalRole
}

const RANK: Record<ExternalRole, number> = { viewer: 10, operator: 20, admin: 30 }

/** Forme comparable d'un DN ou d'un nom de groupe. */
export function normalizeGroup(raw: string): string {
  return raw
    .normalize('NFC')
    .trim()
    .toLowerCase()
    .replace(/\s*([,=+])\s*/g, '$1')
}

/** Valeur du premier RDN d'un DN (« cn=admins,dc=… » → « admins »), sinon le nom lui-même. */
export function groupShortName(raw: string): string {
  const n = normalizeGroup(raw)
  const m = /^[a-z][a-z0-9-]*=((?:\\.|[^,\\])*)(,|$)/.exec(n)
  return m ? m[1]!.replace(/\\(.)/g, '$1') : n
}

/** Le groupe de l'utilisateur correspond-il à l'entrée de la table ? */
export function groupMatches(userGroup: string, wanted: string): boolean {
  const u = normalizeGroup(userGroup)
  const w = normalizeGroup(wanted)
  if (!u || !w) return false
  if (u === w) return true
  // Entrée sans « = » : nom court, comparé au premier RDN du groupe de l'utilisateur.
  return !w.includes('=') && groupShortName(u) === w
}

/** Contrat 55 : rôle le plus élevé trouvé, ou null (refus). */
export function resolveRole(groups: readonly string[], groupRoles: readonly GroupRole[]): ExternalRole | null {
  let best: ExternalRole | null = null
  for (const gr of groupRoles) {
    if (!RANK[gr.role]) continue
    if (best && RANK[gr.role] <= RANK[best]) continue
    if (groups.some(g => groupMatches(g, gr.group))) best = gr.role
  }
  return best
}

/** Groupes de l'utilisateur qui ont servi (affichés à l'administrateur lors d'un essai). */
export function matchedGroups(groups: readonly string[], groupRoles: readonly GroupRole[]): string[] {
  return groups.filter(g => groupRoles.some(gr => groupMatches(g, gr.group))).slice(0, 50)
}

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/

/**
 * Identifiant de compte de la console pour une identité externe, ou null s'il
 * n'en reste rien d'utilisable. « Jean.Dupont@exemple.test » → « jean.dupont-exemple.test ».
 */
export function normalizeUsername(raw: string): string | null {
  const s = raw
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[^a-z0-9]+/, '')
    .slice(0, 64)
  return USERNAME_RE.test(s) ? s : null
}
