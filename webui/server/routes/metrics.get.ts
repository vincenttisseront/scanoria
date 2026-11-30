// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /metrics (J10, contrat 58) : format texte Prometheus 0.0.4.
// Accès : jeton « Authorization: Bearer scm_… » (portée metrics), ou adresse
// d'un réseau d'administration déclaré si l'administrateur le permet ; jamais
// anonyme depuis ailleurs. Jetons refusés limités par adresse.

import { defineEventHandler, getHeader, setHeader, setResponseStatus } from 'h3'
import { getPool } from '../utils/db'
import { clientAddress } from '../utils/http'
import { getConfig } from '../utils/config'
import { readPublishedState, stateSection } from '../utils/appliance'
import { cachedMetrics } from '../metrics/collect'
import { CONTENT_TYPE } from '../metrics/format'
import { badMetricsTokenLimiter, getMetricsSettings, inNetworks, verifyToken } from '../metrics/tokens'

async function adminNetworks(): Promise<string[]> {
  const pub = await readPublishedState(getConfig().stateFile).catch(() => null)
  const fw = stateSection<{ admin_networks?: unknown }>(pub?.state ?? null, 'firewall')
  return Array.isArray(fw?.admin_networks) ? fw.admin_networks.filter((x): x is string => typeof x === 'string') : []
}

export default defineEventHandler(async (event) => {
  setHeader(event, 'cache-control', 'no-store')
  setHeader(event, 'x-content-type-options', 'nosniff')
  const db = getPool()
  const ip = clientAddress(event) ?? 'unknown'
  const authz = getHeader(event, 'authorization')
  let allowed = false
  if (authz) {
    const m = /^bearer\s+(\S+)$/i.exec(authz)
    // Un jeton valide passe toujours : seuls les échecs comptent, pour qu'une
    // adresse de sortie partagée (NAT) ne bloque pas le Prometheus légitime.
    allowed = !!m && (await verifyToken(db, m[1]!)) !== null
    if (!allowed) {
      if (badMetricsTokenLimiter.isBlocked(ip)) {
        setResponseStatus(event, 429)
        setHeader(event, 'retry-after', badMetricsTokenLimiter.retryAfterSeconds(ip))
        return 'rate limited\n'
      }
      badMetricsTokenLimiter.hit(ip)
    }
  }
  else if ((await getMetricsSettings(db)).allow_admin_networks) {
    allowed = inNetworks(clientAddress(event), await adminNetworks())
  }
  if (!allowed) {
    setResponseStatus(event, 401)
    setHeader(event, 'www-authenticate', 'Bearer realm="scanoria-metrics"')
    setHeader(event, 'content-type', 'text/plain; charset=utf-8')
    return 'unauthorized\n'
  }
  const body = await cachedMetrics(db)
  if (body === null) {
    setResponseStatus(event, 503)
    setHeader(event, 'content-type', 'text/plain; charset=utf-8')
    return 'metrics unavailable\n'
  }
  setHeader(event, 'content-type', CONTENT_TYPE)
  return body
})
