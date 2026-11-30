// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : synchronisation quotidienne légère des comptes LDAP
// (réglage `sync` du fournisseur, actif par défaut). Pour chaque identité
// rattachée, l'entrée est relue par son sujet avec le compte de liaison :
// - disparue de l'annuaire → compte désactivé, sessions révoquées ;
// - plus aucun groupe correspondant → sessions révoquées (la connexion
//   suivante sera refusée) ;
// - rôle changé → rôle mis à jour.
// Un annuaire injoignable ne désactive rien : l'erreur est notée sur le
// fournisseur, comme une base des utilisateurs introuvable ou une disparition
// massive (plus de 5 comptes et de 20 % d'un coup). Les comptes OIDC sont
// revus à leur connexion suivante.

import type { Queryable } from '../utils/db'
import { writeAudit } from '../utils/audit'
import { revokeUserSessions } from '../utils/sessions'
import { IdpError } from './errors'
import { ldapProvider } from './providers'
import { ldapResolveSubjects } from './providers/ldap'
import { deactivateExternal } from './provision'
import { resolveRole } from './roles'
import { listProviders, providerSecret } from './store'

export const SYNC_EVERY_MS = 24 * 3600_000
const MAX_IDENTITIES = 10_000
/** Au-delà de 5 comptes ET de 20 % des comptes revus disparus d'un coup, rien n'est désactivé. */
const MASS_GONE_MIN = 5
const MASS_GONE_RATIO = 0.2

export interface SyncReport {
  provider: string
  checked: number
  deactivated: number
  revoked: number
  roles: number
  error: string | null
}

async function syncAudit(db: Queryable, action: string, userId: string, details: Record<string, unknown>): Promise<void> {
  await writeAudit(db, { actor: { type: 'system' }, action: `identity.sync.${action}`, outcome: 'success', targetType: 'user', targetId: userId, details })
}

export async function syncDirectories(db: Queryable): Promise<SyncReport[]> {
  const reports: SyncReport[] = []
  for (const provider of await listProviders(db, { enabledOnly: true, kind: 'ldap' })) {
    const report: SyncReport = { provider: provider.name, checked: 0, deactivated: 0, revoked: 0, roles: 0, error: null }
    reports.push(report)
    let config
    try {
      config = ldapProvider.parse(provider.config)
    }
    catch {
      report.error = 'E_IDP_CONFIG'
      continue
    }
    if (!config.sync) continue
    const { rows } = await db.query<{ user_id: string, username: string, role: string, subject: string }>(
      `SELECT ui.user_id::text, u.username, u.role, ui.subject FROM user_identities ui JOIN users u ON u.id = ui.user_id
        WHERE ui.provider_id = $1 AND u.is_active ORDER BY ui.created_at LIMIT ${MAX_IDENTITIES}`,
      [provider.id])
    if (!rows.length) continue
    let found
    try {
      found = await ldapResolveSubjects(config, await providerSecret(db, provider), rows.map(r => r.subject))
    }
    catch (err) {
      report.error = err instanceof IdpError ? err.code : 'E_IDP_UNREACHABLE'
      await db.query('UPDATE auth_providers SET last_error = $2 WHERE id = $1', [provider.id, report.error])
      continue
    }
    // Garde-fou : une disparition massive (base déplacée, filtre changé, annuaire partiel)
    // ne désactive rien ; l'erreur est posée sur le fournisseur pour l'administrateur.
    const gone = rows.filter(r => found.has(r.subject) && found.get(r.subject) === null).length
    if (gone > MASS_GONE_MIN && gone > rows.length * MASS_GONE_RATIO) {
      report.error = 'E_IDP_MASS_DISAPPEARANCE'
      await db.query('UPDATE auth_providers SET last_error = $2 WHERE id = $1', [provider.id, report.error])
      await writeAudit(db, { actor: { type: 'system' }, action: 'identity.sync.halted', outcome: 'failure', targetType: 'auth-provider', targetId: provider.id, details: { provider: provider.name, gone, checked: rows.length } })
      continue
    }
    for (const r of rows) {
      if (!found.has(r.subject)) continue
      report.checked++
      const identity = found.get(r.subject)
      const details = { provider: provider.name, username: r.username }
      if (!identity) {
        if (await deactivateExternal(db, Number(r.user_id))) {
          report.deactivated++
          await syncAudit(db, 'deactivate', r.user_id, details)
        }
        continue
      }
      const role = resolveRole(identity.groups, provider.group_roles)
      if (!role) {
        if (await revokeUserSessions(db, Number(r.user_id))) report.revoked++
        await syncAudit(db, 'no-role', r.user_id, details)
      }
      else if (role !== r.role) {
        await db.query('UPDATE users SET role = $2, updated_at = now() WHERE id = $1', [Number(r.user_id), role])
        report.roles++
        await syncAudit(db, 'role', r.user_id, { ...details, from: r.role, to: role })
      }
    }
  }
  return reports
}
