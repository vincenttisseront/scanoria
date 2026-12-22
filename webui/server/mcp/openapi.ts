// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI du serveur MCP (1.4.0, M1, M2, M8), repris par
// server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const MCP_OPS: Record<string, Record<string, Op>> = {
  '/mcp': {
    post: { summary: 'MCP endpoint (Streamable HTTP, stateless, JSON responses): one JSON-RPC message per request (initialize, ping, tools/list, tools/call; notifications → 202). Bearer personal MCP token (scp_…) or OAuth access token (sco_…, 1.4.4), role capped at operator; projects marked "no AI" are invisible; texts from analysed code have secrets masked. Foreign Origin → 403, disabled → 403 E_MCP_DISABLED. Not under /api: no session', role: 'public' },
    get: { summary: '405: no server-initiated SSE stream', role: 'public' },
    delete: { summary: '405: no MCP session to close', role: 'public' },
  },
  '/mcp/upload': {
    put: { summary: '1.4.16: source archive of code that is not pushed yet (raw zip, tar or tar.gz, 100 MiB at most). Authorization: Upload scu_… — the single-use ticket of the MCP tool prepare_local_scan (15 minutes, one project); token, account, scope and project visibility are rechecked. Queues an isolated scan → 201 {scan_id, number}; 401 E_TICKET_INVALID, 413 E_TOO_LARGE, 400 E_ARCHIVE_FORMAT, 429 E_QUOTA. Not under /api: no session', role: 'public', status: 201 },
  },
  '/api/account/mcp-tokens': {
    get: { summary: 'My MCP tokens (never their value), MCP endpoint address, global switch, my last calls, effective role through MCP (never admin)', role: 'viewer' },
    post: { summary: 'New personal MCP token {name, expires_in_days? (1–90, default 30), scopes? (read always, plus scan and exception:request for an operator), project_ids?} → 201 {token, item, endpoint}; the value is returned only here, only its SHA-256 is kept; 10 active tokens at most', role: 'viewer', status: 201 },
  },
  '/api/account/mcp-tokens/{id}': {
    delete: { summary: 'Revoke one of my MCP tokens', role: 'viewer' },
  },
  '/api/account/mcp-bridge': {
    get: { summary: 'Download the scanoria-mcp stdio bridge (Node.js, no dependency) for MCP clients that only start a local program (Claude Desktop)', role: 'viewer' },
  },
  '/.well-known/oauth-protected-resource/mcp': {
    get: { summary: 'OAuth protected resource metadata of the MCP endpoint (RFC 9728): resource, authorization server (this appliance), scopes. Also served at /.well-known/oauth-protected-resource. 404 when MCP is disabled', role: 'public' },
  },
  '/.well-known/oauth-authorization-server': {
    get: { summary: 'Built-in OAuth 2.1 authorization server metadata (RFC 8414): code + PKCE S256, public clients, client ID metadata documents, dynamic registration, iss in the redirect (RFC 9207)', role: 'public' },
  },
  '/oauth/authorize': {
    get: { summary: 'Start of the OAuth flow (response_type=code, client_id, redirect_uri, code_challenge, code_challenge_method=S256, state, scope, resource = the MCP endpoint): redirects to the console consent page /oauth/consent. Not under /api', role: 'public' },
  },
  '/oauth/token': {
    post: { summary: 'Token endpoint (form-urlencoded): authorization_code (60 s single-use code, PKCE S256) or refresh_token (rotated; a reused refresh token revokes the authorization) → {access_token sco_ (1 h), refresh_token scr_, expires_in, scope}', role: 'public' },
  },
  '/oauth/register': {
    post: { summary: 'Dynamic client registration (RFC 7591, JSON {redirect_uris, client_name?}): always a public client; redirect URIs must be HTTPS or loopback HTTP; unused clients removed after a day → 201', role: 'public', status: 201 },
  },
  '/oauth/revoke': {
    post: { summary: 'Token revocation (RFC 7009, form-urlencoded {token, client_id?}): the access or refresh token revokes the whole authorization; always 200', role: 'public' },
  },
  '/api/oauth/requests/{id}': {
    get: { summary: 'Pending OAuth authorization request for the consent page: client name and origin, redirect host (loopback warning), requested scopes, the user role', role: 'viewer' },
  },
  '/api/oauth/requests/{id}/decision': {
    post: { summary: 'Approve or deny an OAuth request {approve, scopes (read always; scan and exception:request for an operator), project_ids?, days (1–90)} → {redirect}: the client address with code (or error=access_denied), state and iss. One OAuth authorization per user and client: a new one replaces the previous', role: 'viewer' },
  },
  '/api/system/mcp': {
    get: { summary: 'MCP access: global switch, every user\'s MCP tokens, call journal (tool, project, duration, size; never the content; 30 days)', role: 'admin' },
    patch: { summary: 'Turn the MCP endpoint on or off for everyone {enabled}; tokens are kept', role: 'admin' },
  },
  '/api/system/mcp/tokens/{id}': {
    delete: { summary: 'Revoke any user\'s MCP token', role: 'admin' },
  },
}
