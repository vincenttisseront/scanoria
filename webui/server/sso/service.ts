// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier B, contrat 56) : lecture de l'état et changements de la
// connexion unique d'un module, puis passe de cohérence avec le fournisseur.

import type { Queryable } from '../utils/db'
import type { ConsoleConfig } from '../utils/config'
import { readModulesState, type InstalledModule } from '../utils/catalog'
import { submitRequest, type Requester } from '../utils/requests'
import { writeAudit, type AuditActor } from '../utils/audit'
import { notify } from '../notify'
import {
  SSO_MODULES, isSsoModule, needsReconcile, readActiveOidc, readSsoSettings, readSsoStatus, ssoView, writeSsoSetting,
  type SsoModule, type SsoView,
} from './index'

export const SYSTEM_REQUESTER: Requester = { userId: 0, username: 'system' }
const SYSTEM_ACTOR: AuditActor = { type: 'system', username: 'system' }

const statusFile = (cfg: ConsoleConfig) => cfg.ssoStatusFile ?? '/var/lib/scanoria/sso/status.json'

async function pendingRequest(db: Queryable, moduleId: string): Promise<string | null> {
  const { rows } = await db.query<{ id: string }>(
    `SELECT id FROM helper_requests
      WHERE type = 'configure-service-sso' AND status IN ('pending', 'running') AND params->>'module_id' = $1
        AND created_at > now() - interval '1 hour'
      ORDER BY created_at DESC LIMIT 1`,
    [moduleId],
  )
  return rows[0]?.id ?? null
}

export async function getSsoView(db: Queryable, cfg: ConsoleConfig, moduleId: string, installed: InstalledModule | undefined, isAdmin: boolean): Promise<SsoView & { pending_request: string | null }> {
  const supported = isSsoModule(moduleId)
  const [provider, settings, status] = supported
    ? await Promise.all([readActiveOidc(db), readSsoSettings(db), readSsoStatus(statusFile(cfg))])
    : [null, {}, {}] as const
  const view = ssoView({
    moduleId, installed, provider, isAdmin,
    setting: (settings as Record<string, never>)[moduleId],
    status: (status as Record<string, never>)[moduleId],
  })
  return { ...view, pending_request: supported ? await pendingRequest(db, moduleId) : null }
}

export class SsoError extends Error {
  constructor(public status: number, public code: 'E_SSO_UNSUPPORTED' | 'E_PRECONDITION' | 'E_SSO_PROVIDER' | 'E_SSO_CLIENT' | 'E_HELPER_BUSY') {
    super(code)
  }
}

export interface SsoChange { enabled: boolean, client_id?: string | null, declined?: boolean }

/**
 * Change l'état voulu, puis dépose configure-service-sso (sauf un simple « plus tard »).
 * Activer exige un fournisseur OIDC actif et un client public utilisable.
 */
export async function changeSso(db: Queryable, cfg: ConsoleConfig, moduleId: string, installed: InstalledModule | undefined,
  input: SsoChange, ctx: { actor: AuditActor, requester: Requester }): Promise<{ requestId: string | null }> {
  if (!isSsoModule(moduleId)) throw new SsoError(409, 'E_SSO_UNSUPPORTED')
  if (!installed || installed.status !== 'healthy' || !installed.enabled) throw new SsoError(409, 'E_PRECONDITION')
  if (await pendingRequest(db, moduleId)) throw new SsoError(409, 'E_HELPER_BUSY')
  const settings = await readSsoSettings(db)
  const prev = settings[moduleId]
  const clientId = input.client_id === undefined ? (prev?.client_id ?? null) : (input.client_id || null)
  if (input.enabled) {
    const provider = await readActiveOidc(db)
    if (!provider) throw new SsoError(409, 'E_SSO_PROVIDER')
    if (!clientId && !provider.public) throw new SsoError(400, 'E_SSO_CLIENT')
  }
  const declined = input.enabled ? false : (input.declined ?? prev?.declined ?? false)
  await writeSsoSetting(db, moduleId, { enabled: input.enabled, client_id: clientId, declined }, ctx.requester.userId || null)
  // « Plus tard » sur la proposition : rien à appliquer tant que rien n'était actif.
  const status = (await readSsoStatus(statusFile(cfg)))[moduleId]
  const apply = input.enabled || prev?.enabled === true || status?.state === 'active' || status?.state === 'error'
  let req: Awaited<ReturnType<typeof submitRequest>> | null = null
  if (apply) {
    try {
      req = await submitRequest(db, cfg.requestsDir, 'configure-service-sso', { module_id: moduleId }, ctx.requester)
    }
    catch (err) {
      // Demande non déposée : le réglage ne doit pas annoncer ce qui n'est pas appliqué.
      await writeSsoSetting(db, moduleId, prev ?? { enabled: false, client_id: null, declined: false }, ctx.requester.userId || null)
      throw err
    }
  }
  await writeAudit(db, {
    actor: ctx.actor,
    action: input.enabled ? 'sso.module.enable' : (apply ? 'sso.module.disable' : 'sso.module.decline'),
    outcome: 'success',
    targetType: 'module',
    targetId: moduleId,
    requestId: req?.id,
    details: { client: clientId ? 'module' : 'console' },
  })
  return { requestId: req?.id ?? null }
}

/**
 * Passe périodique : un module dont la connexion unique ne correspond plus au
 * fournisseur actif (retiré, changé, module réinstallé) reçoit une nouvelle
 * demande ; le helper le remet en cohérence ou le repasse en compte local. Un
 * retour au compte local imposé est signalé (appliance.alert), jamais en silence.
 */
export async function ssoReconcile(db: Queryable, cfg: ConsoleConfig): Promise<string[]> {
  const [mods, provider, settings, status] = await Promise.all([
    readModulesState(cfg.modulesStateFile), readActiveOidc(db), readSsoSettings(db), readSsoStatus(statusFile(cfg)),
  ])
  const submitted: string[] = []
  for (const mid of SSO_MODULES) {
    const st = status[mid]
    if (st?.reverted && st.state !== 'active') {
      await notify(db, {
        event: 'appliance.alert',
        dedupKey: `appliance.alert:sso-reverted:${mid}:${st.at ?? ''}`.slice(0, 200),
        data: { title: `${mid}: single sign-on turned off, local accounts only (${st.reason ?? 'provider'})`, facts: { module: mid, reason: st.reason ?? 'provider' }, link: `/catalog/${mid}` },
      }).catch(() => 0)
    }
    const installed = mods.modules.find(m => m.id === mid)
    const why = needsReconcile({ installed, provider, setting: settings[mid], status: st })
    if (!why || await pendingRequest(db, mid)) continue
    const req = await submitRequest(db, cfg.requestsDir, 'configure-service-sso', { module_id: mid as SsoModule }, SYSTEM_REQUESTER)
    await writeAudit(db, {
      actor: SYSTEM_ACTOR, action: 'sso.module.reconcile', outcome: 'success', targetType: 'module', targetId: mid,
      requestId: req.id, details: { reason: why },
    })
    submitted.push(mid)
  }
  return submitted
}
