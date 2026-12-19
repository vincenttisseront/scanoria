// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI des notifications et du rapport mensuel (0.9, chantier A,
// F10, I20), repris par server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const NOTIFY_OPS: Record<string, Record<string, Op>> = {
  '/api/notifications/channels': {
    get: { summary: 'Notification channels (SMTP, signed webhook) with delivery counts; never the password nor the HMAC secret', role: 'admin' },
    post: { summary: 'New channel {kind: smtp|webhook|mattermost|teams|matrix|syslog, name, config, password? (smtp), url? (mattermost, teams: incoming webhook address, stored encrypted), token? (matrix, stored encrypted)} → 201 {id, secret}; addresses must be HTTPS (syslog: TLS by default), never loopback nor the appliance; a webhook HMAC secret is generated and returned only here; SMTP: administrators get the default subscriptions', role: 'admin', status: 201 },
  },
  '/api/notifications/channels/{id}': {
    patch: { summary: 'Rename, enable or disable, replace config, change the SMTP password, rotate the webhook secret (returned once), replace the Mattermost or Teams address {url} or the Matrix token {token}', role: 'admin' },
    delete: { summary: 'Delete a channel, its subscriptions, pending deliveries and secret', role: 'admin' },
  },
  '/api/notifications/channels/{id}/test': { post: { summary: 'Send a test message now (email to the administrator, signed webhook, Mattermost, Teams, Matrix or syslog frame) → {ok, error}', role: 'admin' } },
  '/api/notifications/subscriptions': {
    get: { summary: 'All subscriptions (query channel_id)', role: 'admin' },
    post: { summary: 'Subscribe a channel, or a user on an SMTP channel, to events {channel_id, events, project_id?, user_id?, scope?}; a user only gets events their role may see; scope mine (1.3.2, W17, personal subscriptions to veille.alert only): only what affects the files the user owns (CODEOWNERS) or the components they follow', role: 'admin' },
  },
  '/api/notifications/subscriptions/{id}': { delete: { summary: 'Remove a subscription (administrators: any; others: their own)', role: 'viewer' } },
  '/api/notifications/deliveries': { get: { summary: 'Latest deliveries (query channel_id, status, limit): status, attempts, error; never the content', role: 'admin' } },
  '/api/notifications/me': {
    get: { summary: 'Personal subscriptions (with their scope), SMTP channel, account address, events allowed by the role and mine_events (events that accept scope mine)', role: 'viewer' },
    post: { summary: 'Subscribe oneself by email {events, project_id?, scope?: all|mine}; scope mine (veille.alert only) receives only what affects the files one owns (CODEOWNERS) or the components one follows', role: 'viewer' },
  },
  '/api/reports/monthly': {
    get: { summary: 'Monthly reports (query project_id, limit): status, totals, AI comment present', role: 'viewer' },
    post: { summary: 'Produce again the report of a finished month {period: YYYY-MM-01, project_id?} → 202 {id}', role: 'admin', status: 202 },
  },
  '/api/reports/monthly/{id}/pdf': { get: { summary: 'PDF of a report, checked against its SHA-256 before being served', role: 'viewer' } },
}
