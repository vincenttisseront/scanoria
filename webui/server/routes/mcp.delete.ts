// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /mcp (1.4.0, M1) : 405. Le point MCP est sans état : ni flux SSE
// ouvert par le serveur, ni session à fermer (transport Streamable HTTP).

import { defineEventHandler, setHeader, setResponseStatus } from 'h3'

export default defineEventHandler((event) => {
  setHeader(event, 'allow', 'POST')
  setHeader(event, 'cache-control', 'no-store')
  setHeader(event, 'content-type', 'application/json')
  setResponseStatus(event, 405)
  return JSON.stringify({ error: 'E_METHOD_NOT_ALLOWED' })
})
