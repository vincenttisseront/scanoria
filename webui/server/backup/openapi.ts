// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins et schémas OpenAPI des sauvegardes globales (1.0, chantier C,
// § 10), repris par server/api/openapi.json.get.ts.

import { z } from 'zod'
import { destinationBodySchema, destinationUpdateSchema } from './backups'
import { keyConfirmSchema, keyCreateSchema, restoreBodySchema, runBodySchema, settingsBodySchema } from './schemas'

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const BACKUP_OPS: Record<string, Record<string, Op>> = {
  '/api/backups': {
    get: { summary: 'Global backups (§ 10): key state and public fingerprint (never the key), destinations (user name and hint of the SMB or S3 secret, never the secret), last 100 runs with their secret-free inventory, settings {external}, health (failed, key, none, stale, untested, external, ok) and schedule. Human administrators only', role: 'admin' },
  },
  '/api/backups/settings': {
    put: { summary: 'Backup settings {external: the appliance is backed up outside itself, e.g. the whole VM by the hypervisor or a backup tool}. With no destination, health is then external instead of none and no warning is raised (dashboard, banner)', role: 'admin', body: 'BackupSettings' },
  },
  '/api/backups/key': {
    post: { summary: 'Create the backup key {mode: generate} (returned ONCE in this response, pending until confirmed) or take over an existing one {mode: import, value} (confirmed at once). Refused 409 key-confirmed once a key is confirmed (no rotation in 1.0)', role: 'admin', body: 'BackupKeyCreate' },
  },
  '/api/backups/key/confirm': {
    post: { summary: 'Confirm that the pending key was copied {value: the whole key, pasted back from where it was stored}; only then does the helper use it', role: 'admin', body: 'BackupKeyConfirm' },
  },
  '/api/backups/destinations': {
    post: { summary: 'Declare a destination {name, kind: local|smb|nfs|s3, config, credential? {username, secret} (SMB password or S3 access key and secret, encrypted at once and never returned), retention_days, retention_count, enabled}. With no confirmed key, a new key is created and returned once as key {value, fingerprint}. The helper tests it (test-backup-destination: resolution, forbidden addresses, pinning, firewall, probe file) → 202 {destination, request_id, key?}', role: 'admin', body: 'BackupDestinationCreate', status: 202 },
  },
  '/api/backups/destinations/{id}': {
    put: { summary: 'Change a destination (kind fixed; credential absent = unchanged); a changed address or access is tested again before any backup → 200 {destination, request_id}', role: 'admin', body: 'BackupDestinationUpdate' },
    delete: { summary: 'Remove a destination and its history (archives stay on it); the helper withdraws its pinning and firewall rule → 202', role: 'admin', status: 202 },
  },
  '/api/backups/destinations/{id}/test': { post: { summary: 'Test a destination again (waiting indicator in the console) → 202', role: 'admin', status: 202 } },
  '/api/backups/runs': {
    post: { summary: 'Back up now {destination_id?} (all enabled destinations when absent); refused 409 with reason key (no confirmed key), no-destination, untested, disabled, busy → 202 {runs: [{run_id, request_id}]}', role: 'admin', body: 'BackupRunCreate', status: 202 },
  },
  '/api/backups/runs/{id}/verify': { post: { summary: 'Verify a backup: download, decrypt, check every SHA-256 of the manifest, restore the database into a throw-away database → 202', role: 'admin', status: 202 } },
  '/api/backups/runs/{id}/restore': { post: { summary: 'Restore a backup after the console confirmation modal {confirm: true}: verification first, snapshot, console stopped, restored, health checked, rolled back automatically if unhealthy → 202', role: 'admin', body: 'BackupRestore', status: 202 } },
}

const json = (s: z.ZodType) => z.toJSONSchema(s, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>

export function backupSchemas(): Record<string, Record<string, unknown>> {
  return {
    BackupKeyCreate: json(keyCreateSchema),
    BackupKeyConfirm: json(keyConfirmSchema),
    BackupDestinationCreate: json(destinationBodySchema),
    BackupDestinationUpdate: json(destinationUpdateSchema),
    BackupRunCreate: json(runBodySchema),
    BackupRestore: json(restoreBodySchema),
    BackupSettings: json(settingsBodySchema),
  }
}
