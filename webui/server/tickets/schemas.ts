// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Schémas zod des routes des tickets (0.9, chantier B : H9, I26).

import { z } from 'zod'
import { MIN_SEVERITY_CHOICES } from './trackers'

// Aucun caractère de contrôle (C0, DEL).
const name = z.string().trim().min(1).max(100).refine(v => !Array.from(v).some(c => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7F))
const token = z.string().min(8).max(4096).regex(/^[\x21-\x7e]+$/)
const issueType = z.string().trim().min(1).max(60).regex(/^[\p{L}\p{N} _-]+$/u)
const locale = z.enum(['fr', 'en'])

export const trackerCreateSchema = z.object({
  kind: z.literal('jira'),
  name,
  base_url: z.string().min(9).max(512).regex(/^https:\/\/[^\s/?#@]+(\/[^\s?#@]*)?$/),
  token,
  issue_type: issueType.optional(),
  locale: locale.optional(),
}).strict()

export const trackerPatchSchema = z.object({
  enabled: z.boolean().optional(),
  name: name.optional(),
  token: token.optional(),
  issue_type: issueType.nullable().optional(),
  locale: locale.nullable().optional(),
}).strict().refine(p => Object.keys(p).length > 0)

/** Clé Jira (« SEC ») ou dépôt de la même forge (« equipe/tickets »). */
export const projectTicketSchema = z.object({
  tracker_id: z.uuid().nullable(),
  project_key: z.string().trim().min(1).max(100).regex(/^[A-Za-z0-9._/-]+$/).nullable(),
  min_severity: z.enum(MIN_SEVERITY_CHOICES),
}).strict()

export const findingTicketSchema = z.object({
  /** Rattachement manuel à un ticket ouvert du même projet. */
  ticket_id: z.uuid().optional(),
}).strict()
