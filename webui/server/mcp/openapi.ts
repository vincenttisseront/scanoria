// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI du serveur MCP (1.4.0, M1, M2, M8), repris par
// server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const MCP_OPS: Record<string, Record<string, Op>> = {
  '/mcp': {
    post: { summary: 'MCP endpoint (Streamable HTTP, stateless, JSON responses): one JSON-RPC message per request (initialize, ping, tools/list, tools/call; notifications → 202). Bearer personal MCP token (scp_…), role capped at operator; projects marked "no AI" are invisible; texts from analysed code have secrets masked. Foreign Origin → 403, disabled → 403 E_MCP_DISABLED. Not under /api: no session', role: 'public' },
    get: { summary: '405: no server-initiated SSE stream', role: 'public' },
    delete: { summary: '405: no MCP session to close', role: 'public' },
  },
  '/api/account/mcp-tokens': {
    get: { summary: 'My MCP tokens (never their value), MCP endpoint address, global switch, my last calls, effective role through MCP (never admin)', role: 'viewer' },
    post: { summary: 'New personal MCP token {name, expires_in_days? (1–90, default 30), scopes? (read always, plus scan and exception:request for an operator), project_ids?} → 201 {token, item, endpoint}; the value is returned only here, only its SHA-256 is kept; 10 active tokens at most', role: 'viewer', status: 201 },
  },
  '/api/account/mcp-tokens/{id}': {
    delete: { summary: 'Revoke one of my MCP tokens', role: 'viewer' },
  },
  '/api/system/mcp': {
    get: { summary: 'MCP access: global switch, every user\'s MCP tokens, call journal (tool, project, duration, size; never the content; 30 days)', role: 'admin' },
    patch: { summary: 'Turn the MCP endpoint on or off for everyone {enabled}; tokens are kept', role: 'admin' },
  },
  '/api/system/mcp/tokens/{id}': {
    delete: { summary: 'Revoke any user\'s MCP token', role: 'admin' },
  },
}
