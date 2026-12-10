// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Corps des routes /api/backups (hors destinations, dans backups.ts).

import { z } from 'zod'
import { uuidSchema } from '#shared/schemas'
import { BACKUP_KEY_RE } from '#shared/backups'

export const keyCreateSchema = z.discriminatedUnion('mode', [
  z.strictObject({ mode: z.literal('generate') }),
  z.strictObject({ mode: z.literal('import'), value: z.string().trim().min(43).max(43) }),
])
export const keyConfirmSchema = z.strictObject({ value: z.string().trim().regex(BACKUP_KEY_RE) })
export const runBodySchema = z.strictObject({ destination_id: uuidSchema.optional() })
export const restoreBodySchema = z.strictObject({ confirm: z.literal(true) })
export const settingsBodySchema = z.strictObject({ external: z.boolean() })
