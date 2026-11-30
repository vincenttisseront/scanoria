// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10, contrat 58 : écriture du format texte Prometheus 0.0.4.
// - noms préfixés « scanoria_ », validés ([a-zA-Z_:][a-zA-Z0-9_:]*) ;
// - étiquettes validées, valeurs échappées (\, ", saut de ligne) ;
// - HELP échappé (\, saut de ligne), une famille = HELP, TYPE, échantillons ;
// - valeurs non finies écrites NaN, +Inf, -Inf.
// Aucune dépendance : le module est aussi chargé seul par tests/b54-supervision.sh.

export const CONTENT_TYPE = 'text/plain; version=0.0.4; charset=utf-8'

export type MetricType = 'gauge' | 'counter' | 'untyped'

export interface Sample {
  labels?: Record<string, string>
  value: number
}

export interface MetricFamily {
  name: string
  help: string
  type: MetricType
  samples: Sample[]
}

const NAME_RE = /^scanoria_[a-zA-Z0-9_:]*$/
const LABEL_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/

export function escapeHelp(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/\n/g, '\\n')
}

export function escapeLabelValue(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n')
}

export function formatValue(v: number): string {
  if (Number.isNaN(v)) return 'NaN'
  if (v === Number.POSITIVE_INFINITY) return '+Inf'
  if (v === Number.NEGATIVE_INFINITY) return '-Inf'
  return String(v)
}

function labelsText(labels: Record<string, string> | undefined): string {
  const entries = Object.entries(labels ?? {})
  if (!entries.length) return ''
  for (const [k] of entries) {
    if (!LABEL_RE.test(k) || k.startsWith('__')) throw new Error(`invalid label name ${k}`)
  }
  return `{${entries.map(([k, v]) => `${k}="${escapeLabelValue(String(v))}"`).join(',')}}`
}

/** Corps de la réponse /metrics ; une famille sans échantillon est omise. */
export function renderMetrics(families: MetricFamily[]): string {
  const out: string[] = []
  const seen = new Set<string>()
  for (const f of families) {
    if (!NAME_RE.test(f.name)) throw new Error(`invalid metric name ${f.name}`)
    if (seen.has(f.name)) throw new Error(`duplicate metric ${f.name}`)
    seen.add(f.name)
    if (!f.samples.length) continue
    out.push(`# HELP ${f.name} ${escapeHelp(f.help)}`, `# TYPE ${f.name} ${f.type}`)
    const series = new Set<string>()
    for (const s of f.samples) {
      const l = labelsText(s.labels)
      if (series.has(l)) continue
      series.add(l)
      out.push(`${f.name}${l} ${formatValue(s.value)}`)
    }
  }
  return out.length ? `${out.join('\n')}\n` : ''
}
