// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/system/monitoring (admin) : jetons metrics (jamais leur valeur),
// accès par réseau d'administration, adresse de /metrics et exemple de
// configuration de Prometheus.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { getConfig } from '../../../utils/config'
import { readPublishedState, stateSection } from '../../../utils/appliance'
import { getMetricsSettings, listTokens } from '../../../metrics/tokens'
import { prometheusExample } from '../../../metrics/http'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  const db = getPool()
  const pub = await readPublishedState(getConfig().stateFile).catch(() => null)
  const fqdn = stateSection<{ fqdn?: string | null }>(pub?.state ?? null, 'appliance')?.fqdn ?? null
  const networks = stateSection<{ admin_networks?: unknown }>(pub?.state ?? null, 'firewall')?.admin_networks
  return {
    metrics_url: fqdn ? `https://${fqdn}/metrics` : null,
    settings: await getMetricsSettings(db),
    admin_networks: Array.isArray(networks) ? networks.filter((x): x is string => typeof x === 'string') : [],
    tokens: await listTokens(db),
    prometheus_example: prometheusExample(fqdn),
  }
})
