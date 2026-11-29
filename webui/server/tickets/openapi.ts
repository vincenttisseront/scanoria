// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins et schémas OpenAPI des tickets synchronisés (0.9, chantier B : H9,
// I26), repris par server/api/openapi.json.get.ts. Les schémas des corps sont
// générés depuis les schémas zod qui valident réellement les requêtes.

import { z } from 'zod'
import { findingTicketSchema, projectTicketSchema, trackerCreateSchema, trackerPatchSchema } from './schemas'

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const TICKET_OPS: Record<string, Record<string, Op>> = {
  '/api/tickets/trackers': {
    get: { summary: 'Ticket trackers (H9): one per forge, created automatically, and the declared Jira instances; token hint only, never the token', role: 'admin' },
    post: { summary: 'Declare a Jira instance (HTTPS URL, bearer token encrypted at rest, issue type); 409 E_EXISTS', role: 'admin', body: 'TicketTrackerCreate', status: 201 },
  },
  '/api/tickets/trackers/{id}': {
    patch: { summary: 'Enable or disable a tracker, rename it or rotate its Jira token (which clears a missing permission)', role: 'admin', body: 'TicketTrackerPatch' },
    delete: { summary: 'Remove a Jira tracker that no project uses; remote tickets are kept', role: 'admin', status: 204 },
  },
  '/api/tickets/trackers/{id}/check': { post: { summary: 'Check the tracker access (read only); success clears a missing permission so the next write tries again', role: 'admin' } },
  '/api/tickets/projects/{id}': {
    get: { summary: 'Ticket settings of a project: effective tracker (the project forge by default, and why), target, minimum severity, state', role: 'viewer' },
    put: { summary: 'Choose the tracker, the Jira project key or another repository of the same forge, and the minimum severity (off: no automatic ticket)', role: 'admin', body: 'ProjectTicketSettings' },
  },
  '/api/tickets/findings/{id}': {
    get: { summary: 'Ticket of a finding: state, last synchronisation, verification scan; or why none exists yet', role: 'viewer' },
    post: { summary: 'Create the ticket of a confirmed finding now, or attach it to an open ticket of the same project; never two tickets, never closed by the appliance', role: 'operator', body: 'FindingTicket' },
  },
}

const json = (s: z.ZodType) => z.toJSONSchema(s, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>

export function ticketSchemas(): Record<string, Record<string, unknown>> {
  return {
    TicketTrackerCreate: json(trackerCreateSchema),
    TicketTrackerPatch: json(trackerPatchSchema),
    ProjectTicketSettings: json(projectTicketSchema),
    FindingTicket: json(findingTicketSchema),
  }
}
