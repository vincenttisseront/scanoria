// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10 : corps des requêtes de la page Système > Supervision, vue de la
// configuration de Prometheus, erreurs traduites en réponses de l'API.

import { z } from 'zod'
import { apiError } from '../utils/http'
import { MetricsError } from './tokens'

export const TokenCreate = z.strictObject({
  name: z.string().trim().min(1).max(100).regex(/^[^\r\n]+$/),
  /** Durée de validité en jours ; null : sans échéance. */
  expires_in_days: z.int().min(1).max(3650).nullable().default(365),
})

export const MonitoringPatch = z.strictObject({
  allow_admin_networks: z.boolean(),
})

export function mapMetricsError(err: unknown): never {
  if (err instanceof MetricsError) {
    if (err.status === 404) throw apiError(404, 'E_NOT_FOUND')
    throw apiError(409, 'E_PRECONDITION', { reason: err.code })
  }
  throw err
}

/** Exemple de configuration de Prometheus (le jeton est lu dans un fichier, jamais écrit en clair ici). */
export function prometheusExample(fqdn: string | null): string {
  const host = fqdn ?? 'analyse.exemple.test'
  return [
    'scrape_configs:',
    '  - job_name: scanoria',
    '    scheme: https',
    '    metrics_path: /metrics',
    '    scrape_interval: 30s',
    '    scrape_timeout: 10s',
    '    authorization:',
    '      type: Bearer',
    '      credentials_file: /etc/prometheus/scanoria.token',
    '    tls_config:',
    '      ca_file: /etc/prometheus/scanoria-ca.crt',
    '    static_configs:',
    `      - targets: ['${host}:443']`,
    '',
  ].join('\n')
}
