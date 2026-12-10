// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Sauvegardes globales (1.0, chantier C, CLAUDE.md § 10, contrat 57) :
// constantes et types communs à la console, à son interface et au helper root
// (gbackup.py, mêmes règles de configuration des destinations).

import { z } from 'zod'

export const BACKUP_KINDS = ['local', 'smb', 'nfs', 's3'] as const
export type BackupKind = (typeof BACKUP_KINDS)[number]
export const BACKUP_TRIGGERS = ['schedule', 'manual', 'pre-update'] as const
export type BackupTrigger = (typeof BACKUP_TRIGGERS)[number]
export const BACKUP_STATUSES = ['pending', 'running', 'succeeded', 'failed'] as const
export type BackupStatus = (typeof BACKUP_STATUSES)[number]
export const SMB_VERSIONS = ['3.1.1', '3.0'] as const
export const NFS_VERSIONS = ['4.2', '4.1'] as const

/** Réglage qui désigne la clé confirmée, relu par le helper (gbackup.KEY_SETTING). */
export const BACKUP_KEY_SETTING = 'backup.key_credential_id'
/** Clé affichée mais pas encore confirmée : aucune sauvegarde ne l'utilise. */
export const BACKUP_PENDING_KEY_SETTING = 'backup.pending_key_credential_id'
/** 32 octets en base64url sans remplissage (crypt.mjs KEY_RE). */
export const BACKUP_KEY_RE = /^[A-Za-z0-9_-]{43}$/
/** Nombre de caractères de fin à retaper pour confirmer que la clé est copiée. */
/** Essai de restauration attendu au moins tous les N jours (gbackup.RESTORE_TEST_DAYS). */
export const RESTORE_TEST_DAYS = 30
/** Au-delà, la dernière sauvegarde réussie est trop ancienne (tâche quotidienne + marge). */
export const BACKUP_STALE_HOURS = 48

export const BACKUP_NAME_RE = /^[a-z0-9][a-z0-9-]{0,39}$/
const SUBPATH_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}(\/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,7}$/
const SHARE_RE = /^[A-Za-z0-9_][A-Za-z0-9 ._$-]{0,79}$/
const EXPORT_RE = /^\/([A-Za-z0-9_][A-Za-z0-9._-]{0,63}(\/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,7})?$/
export const SMB_USER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SMB_DOMAIN_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/
const BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/
const REGION_RE = /^[a-z0-9-]{1,32}$/
const PREFIX_RE = /^([A-Za-z0-9_][A-Za-z0-9._-]{0,63}\/){0,8}$/
export const S3_ACCESS_KEY_RE = /^[A-Za-z0-9+/=._-]{3,128}$/
export const S3_SECRET_RE = /^[\x21-\x7e]{8,256}$/
const HOST_RE = /^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]{1,253})(:[0-9]{1,5})?$/
const ENDPOINT_RE = /^https:\/\/(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]{1,253})(:[0-9]{1,5})?$/

const noDotDot = (s: string) => !s.split('/').includes('..')
const portOk = (s: string) => {
  const m = /:([0-9]{1,5})$/.exec(s.startsWith('[') ? s.slice(s.indexOf(']')) : s)
  return !m || (Number(m[1]) >= 1 && Number(m[1]) <= 65535)
}
const host = z.string().max(260).regex(HOST_RE).refine(portOk, { message: 'port' })
const subPath = z.string().max(520).regex(SUBPATH_RE).refine(noDotDot, { message: 'path' })

export const localConfigSchema = z.strictObject({})
export const smbConfigSchema = z.strictObject({
  host,
  share: z.string().regex(SHARE_RE),
  path: subPath.optional(),
  domain: z.string().regex(SMB_DOMAIN_RE).optional(),
  version: z.enum(SMB_VERSIONS).optional(),
})
export const nfsConfigSchema = z.strictObject({
  host,
  export: z.string().max(520).regex(EXPORT_RE).refine(noDotDot, { message: 'export' }),
  path: subPath.optional(),
  version: z.enum(NFS_VERSIONS).optional(),
})
export const s3ConfigSchema = z.strictObject({
  endpoint: z.string().max(270).regex(ENDPOINT_RE).refine(e => portOk(e.slice(8)), { message: 'port' }),
  bucket: z.string().regex(BUCKET_RE).refine(b => !b.includes('..'), { message: 'bucket' }),
  region: z.string().regex(REGION_RE).optional(),
  prefix: z.string().max(520).regex(PREFIX_RE).refine(noDotDot, { message: 'prefix' }).optional(),
  ca_pem: z.string().max(12000)
    .refine(p => p.includes('-----BEGIN CERTIFICATE-----') && !p.includes('PRIVATE KEY'), { message: 'ca' }).optional(),
})
export const BACKUP_CONFIG_SCHEMAS = { local: localConfigSchema, smb: smbConfigSchema, nfs: nfsConfigSchema, s3: s3ConfigSchema } as const

/** Valeurs vides retirées (formulaire) avant validation : un champ facultatif absent prend le défaut du helper. */
export function compactConfig(config: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(config)) {
    if (typeof v === 'string' && v.trim() === '') continue
    if (v === undefined || v === null) continue
    out[k] = typeof v === 'string' && k !== 'ca_pem' ? v.trim() : v
  }
  return out
}

export interface BackupRequestState {
  id: string
  status: string
  code: string | null
}

export interface BackupDestination {
  id: string
  name: string
  kind: BackupKind
  config: Record<string, string>
  /** Nom d'utilisateur SMB ou identifiant de clé d'accès S3, et indice du secret ; jamais le secret. */
  credential: { username: string | null, hint: string } | null
  retention_days: number
  retention_count: number
  enabled: boolean
  last_test_at: string | null
  last_error: string | null
  created_at: string
  last_success_at: string | null
  last_restore_test_at: string | null
  request: BackupRequestState | null
}

export interface BackupRun {
  id: string
  destination_id: string
  destination_name: string
  trigger: BackupTrigger
  status: BackupStatus
  started_at: string | null
  finished_at: string | null
  size_bytes: number | null
  sha256: string | null
  error: string | null
  restore_tested_at: string | null
  created_by: string | null
  created_at: string
  /** Inventaire sans secret écrit par le helper (backup_runs.contents). */
  contents: BackupContents | null
  request: (BackupRequestState & { mode: 'verify' | 'restore' }) | null
}

export interface BackupContents {
  appliance_version?: string
  schema_version?: number
  fqdn?: string | null
  key_fingerprint?: string
  modules?: { id: string, version?: string }[]
  files?: number
  plain_bytes?: number
  imported?: boolean
  same_key?: boolean
}

export type BackupKeyState = 'none' | 'pending' | 'confirmed'
export interface BackupKeyInfo {
  state: BackupKeyState
  fingerprint: string | null
  created_at: string | null
}

/** Signal de santé des sauvegardes, du plus grave au moins grave. */
export const BACKUP_HEALTH_STATES = ['failed', 'key', 'none', 'stale', 'untested', 'external', 'ok'] as const
export type BackupHealthState = (typeof BACKUP_HEALTH_STATES)[number]
export interface BackupHealth {
  state: BackupHealthState
  last_success_at: string | null
  last_restore_test_at: string | null
  /** Destinations dont la dernière sauvegarde a échoué. */
  failed: string[]
}

/**
 * Réglages des sauvegardes. `external` : l'appliance est sauvegardée en dehors
 * d'elle-même (sauvegarde de la VM par l'hyperviseur ou un outil comme Veeam) ;
 * sans destination, aucune alerte n'est alors levée (état « external »).
 */
export interface BackupSettings {
  external: boolean
}

export interface BackupOverview {
  key: BackupKeyInfo
  settings: BackupSettings
  destinations: BackupDestination[]
  runs: BackupRun[]
  health: BackupHealth
  schedule: { time: string, restore_test_days: number }
}
