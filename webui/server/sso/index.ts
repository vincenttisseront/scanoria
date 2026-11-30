// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier B, contrat 56) : connexion unique des modules « service » par le
// fournisseur OIDC actif de la console.
//
// La console ne fait que deux choses :
//  - elle enregistre l'état voulu, par module, dans appliance_settings
//    « sso.modules » : {"<module>": {enabled, client_id, declined}} ;
//  - elle dépose configure-service-sso {module_id}. Le helper relit lui-même le
//    fournisseur et ce réglage, écrit la configuration, redémarre le module et
//    publie l'état dans /var/lib/scanoria/sso/status.json, que la console lit.
// Aucun secret ne passe par ici : Dependency-Track est un client OIDC public
// (PKCE), le secret client de la console n'est jamais lu pour lui.
//
// Modules : seul Dependency-Track a un OIDC utilisable ; SonarQube Community
// Build et DefectDojo (édition libre) restent en compte local (docs/MODULES.md).

import { readFile } from 'node:fs/promises'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import type { InstalledModule } from '../utils/catalog'

export const SSO_SETTING_KEY = 'sso.modules'
export const SSO_MODULES = ['dependency-track'] as const
export type SsoModule = typeof SSO_MODULES[number]
/** Modules permanents sans connexion unique possible, et pourquoi (affiché dans la console). */
export const SSO_UNSUPPORTED: Record<string, 'community-no-oidc' | 'pro-only'> = {
  sonarqube: 'community-no-oidc',
  defectdojo: 'pro-only',
}
/** Chemin de rappel du frontal de Dependency-Track, à déclarer chez le fournisseur. */
export const SSO_CALLBACK_PATH: Record<SsoModule, string> = { 'dependency-track': '/static/oidc-callback.html' }

export const CLIENT_ID_RE = /^[\w.:@~-]{1,200}$/

/** Corps de POST /api/catalog/modules/:id/sso. */
export const ssoChangeSchema = z.strictObject({
  enabled: z.boolean(),
  client_id: z.string().regex(CLIENT_ID_RE).nullable().optional(),
  declined: z.boolean().optional(),
})

export function isSsoModule(id: string): id is SsoModule {
  return (SSO_MODULES as readonly string[]).includes(id)
}

// --------------------------------------------------------------------------
// Réglage voulu (appliance_settings)
// --------------------------------------------------------------------------

const moduleSettingSchema = z.object({
  enabled: z.boolean(),
  client_id: z.string().regex(CLIENT_ID_RE).nullable().default(null),
  /** Proposition automatique écartée par un administrateur (« plus tard »). */
  declined: z.boolean().default(false),
})
export type SsoModuleSetting = z.infer<typeof moduleSettingSchema>

export async function readSsoSettings(db: Queryable): Promise<Record<string, SsoModuleSetting>> {
  const { rows } = await db.query<{ value: unknown }>(`SELECT value FROM appliance_settings WHERE key = $1`, [SSO_SETTING_KEY])
  const raw = rows[0]?.value
  const out: Record<string, SsoModuleSetting> = {}
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!isSsoModule(k)) continue
    const p = moduleSettingSchema.safeParse(v)
    if (p.success) out[k] = p.data
  }
  return out
}

export async function writeSsoSetting(db: Queryable, moduleId: SsoModule, setting: SsoModuleSetting, userId: number | null): Promise<void> {
  // Mise à jour d'une seule clé du document, sans écraser les autres modules.
  await db.query(
    `INSERT INTO appliance_settings (key, value, updated_at, updated_by)
     VALUES ($1, jsonb_build_object($2::text, $3::jsonb), now(), $4)
     ON CONFLICT (key) DO UPDATE
       SET value = (CASE WHEN jsonb_typeof(appliance_settings.value) = 'object' THEN appliance_settings.value ELSE '{}'::jsonb END)
                   || jsonb_build_object($2::text, $3::jsonb),
           updated_at = now(), updated_by = $4`,
    [SSO_SETTING_KEY, moduleId, JSON.stringify(setting), userId],
  )
}

// --------------------------------------------------------------------------
// Fournisseur OIDC actif (contrat 55) : lecture seule, jamais le secret
// --------------------------------------------------------------------------

export interface ActiveOidc {
  id: string
  name: string
  issuer: string | null
  clientId: string | null
  /** Client public (aucun secret client enregistré) : réutilisable par Dependency-Track. */
  public: boolean
  groupsClaim: string
  groups: number
  updatedAt: string
}

export async function readActiveOidc(db: Queryable): Promise<ActiveOidc | null> {
  const { rows } = await db.query<{
    id: string
    name: string
    issuer: unknown
    client_id: unknown
    public: boolean
    groups_claim: unknown
    groups: number
    updated_at: Date
  }>(
    `SELECT id, name, config->'issuer' AS issuer, config->'client_id' AS client_id, credential_id IS NULL AS public,
            config->'groups_claim' AS groups_claim, jsonb_array_length(group_roles) AS groups, updated_at
       FROM auth_providers WHERE kind = 'oidc' AND enabled ORDER BY id LIMIT 1`,
  )
  const r = rows[0]
  if (!r) return null
  return {
    id: r.id,
    name: r.name,
    issuer: typeof r.issuer === 'string' ? r.issuer : null,
    clientId: typeof r.client_id === 'string' ? r.client_id : null,
    public: r.public,
    groupsClaim: typeof r.groups_claim === 'string' && r.groups_claim ? r.groups_claim : 'groups',
    groups: r.groups,
    updatedAt: new Date(r.updated_at).toISOString(),
  }
}

// --------------------------------------------------------------------------
// État publié par le helper
// --------------------------------------------------------------------------

const statusEntrySchema = z.object({
  state: z.enum(['active', 'disabled', 'error']),
  reason: z.string().max(64).optional(),
  reverted: z.boolean().optional(),
  code: z.string().regex(/^E_[A-Z0-9_]{1,60}$/).optional(),
  error: z.string().max(500).optional(),
  at: z.string().max(40).optional(),
  provider_id: z.string().max(64).nullable().optional(),
  issuer: z.string().max(400).nullable().optional(),
  client_id: z.string().max(200).nullable().optional(),
  applied_at: z.string().max(40).nullable().optional(),
  groups_count: z.number().int().nonnegative().nullable().optional(),
}).loose()
export type SsoStatusEntry = z.infer<typeof statusEntrySchema>

export async function readSsoStatus(path: string): Promise<Record<string, SsoStatusEntry>> {
  let raw: unknown
  try {
    const text = await readFile(path, 'utf8')
    if (text.length > 1024 * 1024) return {}
    raw = JSON.parse(text)
  }
  catch {
    return {}
  }
  const mods = (raw as { modules?: unknown } | null)?.modules
  const out: Record<string, SsoStatusEntry> = {}
  if (!mods || typeof mods !== 'object' || Array.isArray(mods)) return out
  for (const [k, v] of Object.entries(mods as Record<string, unknown>)) {
    const p = statusEntrySchema.safeParse(v)
    if (p.success && isSsoModule(k)) out[k] = p.data
  }
  return out
}

// --------------------------------------------------------------------------
// Vue d'un module
// --------------------------------------------------------------------------

export type SsoState = 'unsupported' | 'unavailable' | 'disabled' | 'active' | 'error'

export interface SsoView {
  module_id: string
  supported: boolean
  /** Raison d'un module sans connexion unique possible. */
  unsupported_reason: string | null
  /** Module installé, sain et actif : la connexion unique peut s'appliquer. */
  ready: boolean
  state: SsoState
  /** Retour au compte local imposé par le retrait ou le changement du fournisseur. */
  reverted: boolean
  reason: string | null
  error: { code: string, message: string | null } | null
  provider: { id: string, name: string, public: boolean } | null
  wanted: boolean
  client_id: string | null
  /** Identifiant client effectivement utilisé par le module (null s'il manque un client public). */
  effective_client_id: string | null
  /** Activation automatique proposée (fournisseur actif, module prêt, pas encore décidé). */
  proposed: boolean
  /** Adresse de rappel à déclarer chez le fournisseur (administrateurs seulement). */
  redirect_uri: string | null
  issuer: string | null
  applied_at: string | null
  local_admin_kept: true
}

export function ssoView(args: {
  moduleId: string
  installed: InstalledModule | undefined
  provider: ActiveOidc | null
  setting: SsoModuleSetting | undefined
  status: SsoStatusEntry | undefined
  isAdmin: boolean
}): SsoView {
  const { moduleId, installed, provider, setting, status, isAdmin } = args
  const supported = isSsoModule(moduleId)
  const ready = !!installed && installed.status === 'healthy' && installed.enabled
  const wanted = setting?.enabled === true
  const clientId = setting?.client_id ?? null
  const effective = clientId ?? (provider?.public ? provider.clientId : null)
  let state: SsoState
  if (!supported) state = 'unsupported'
  else if (!ready) state = 'unavailable'
  else state = status?.state ?? 'disabled'
  const route = (installed as { route?: { url?: string | null } | null } | undefined)?.route?.url ?? null
  const redirect = supported && isAdmin && route ? `${route.replace(/\/+$/, '')}${SSO_CALLBACK_PATH[moduleId as SsoModule]}` : null
  return {
    module_id: moduleId,
    supported,
    unsupported_reason: supported ? null : (SSO_UNSUPPORTED[moduleId] ?? 'no-oidc'),
    ready,
    state,
    reverted: status?.reverted === true && status.state !== 'active',
    reason: status?.reason ?? null,
    // Le message du helper peut citer l'émetteur : réservé aux administrateurs.
    error: status?.code ? { code: status.code, message: isAdmin ? (status.error ?? null) : null } : null,
    provider: provider ? { id: provider.id, name: provider.name, public: provider.public } : null,
    wanted,
    client_id: isAdmin ? clientId : null,
    effective_client_id: isAdmin ? effective : null,
    proposed: supported && ready && !!provider && !wanted && setting?.declined !== true && status?.state !== 'active',
    redirect_uri: redirect,
    issuer: isAdmin ? (status?.issuer ?? provider?.issuer ?? null) : null,
    applied_at: status?.state === 'active' ? (status.applied_at ?? null) : null,
    local_admin_kept: true,
  }
}

/** Modules à rejouer : la demande suivante rend leur état cohérent avec le fournisseur. */
export function needsReconcile(args: {
  installed: InstalledModule | undefined
  provider: ActiveOidc | null
  setting: SsoModuleSetting | undefined
  status: SsoStatusEntry | undefined
}): 'provider-changed' | 'provider-removed' | 'reinstalled' | 'not-wanted' | null {
  const { installed, provider, setting, status } = args
  if (!installed || installed.status !== 'healthy' || !installed.enabled) return null
  const wanted = setting?.enabled === true
  if (status?.state === 'active') {
    if (!wanted) return 'not-wanted'
    if (!provider) return 'provider-removed'
    if (status.provider_id && status.provider_id !== provider.id) return 'provider-changed'
    const applied = Date.parse(status.applied_at ?? '')
    if (Number.isFinite(applied) && Date.parse(provider.updatedAt) > applied) return 'provider-changed'
    return null
  }
  // Module réinstallé (état oublié) alors que la connexion unique reste voulue.
  if (!status && wanted && provider) return 'reinstalled'
  return null
}
