// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Analyses (0.3) : types de l'API /api/scans, couleurs d'état et de verdict,
// messages d'erreur propres aux analyses (espace scans.errors).

export interface ScanSummary {
  id: string
  project_id: string
  project_name: string
  project_slug: string
  number: number
  trigger: string
  priority: number
  effective_priority: number
  ref: string
  commit_sha: string | null
  profile: string
  status: string
  verdict: 'passed' | 'failed' | 'inconclusive' | null
  attempt: number
  error: { code?: string, class?: string, message?: string, retry_at?: string } | null
  replay_of: string | null
  /** J6 (0.6) : source d'une analyse de résultats externes. */
  external_source?: { tool: string, version: string | null, format: string, uploaded_via: string } | null
  queued_at: string
  started_at: string | null
  finished_at: string | null
}

export interface ScanModuleRow {
  module_id: string
  module_version: string
  image_digest: string | null
  feeds: { id: string, version: string | null, updated_at?: string | null }[]
  status: string
  error_class: string | null
  attempts: number
  results_count: number | null
  duration_ms: number | null
  has_log: boolean
  started_at: string | null
  finished_at: string | null
  /** 0.6 (V4) : sortie reprise du cache, et analyse qui l'avait produite (si elle existe encore). */
  reused?: boolean
  reused_from_scan?: string | null
  reused_from_number?: number | null
}

export interface PlanModule {
  id: string
  version: string
  image_digest: string | null
  categories: string[]
  options: Record<string, unknown>
  feeds: { id: string, version: string | null }[]
  timeout_s: number
  history: 'shallow' | 'full'
  reason: 'category' | 'included'
  /** 0.6 (V3, V5) : graphe et durée attendue. */
  after?: string[]
  expected_ms?: number
}

/** Trou de couverture : ceux du plan (profile-*) et ceux de l'ingestion (autres kind). */
export interface CoverageGap {
  kind?: string
  category?: string | null
  module?: string | null
  reason?: string
  path?: string | null
  detail?: string | null
  /** 0.7 : code d'erreur d'un module d'IA en échec (ai-module-failed). */
  code?: string | null
  /** language-without-module (1.0.8 : fichiers détectés, modules qui le couvriraient). */
  language?: string
  files?: number
  modules?: string[]
  /** interfile-partial (1.6.1) : règles arrêtées au délai. */
  rules?: string[]
  /** witness-missed (1.6.6) : défauts témoins non retrouvés, sur `total`. */
  cwes?: string[]
  total?: number
  /** lockfile-missing. */
  manifest?: string
  manager?: string | null
  /** skipped-files. */
  count?: number
  reasons?: Record<string, number>
  /** skipped-files : liste ; output-error (1.1.12) : premier élément en cause. */
  sample?: string[] | string
  /** output-error (1.1.12) : sortie en cause (sarif, cyclonedx). */
  output?: string | null
  /** watch-uncovered (1.3.2, W20) : composants non couverts par type de purl. */
  types?: Record<string, number>
  /** forge-only (1.3.5, W11) : origine des alertes de la forge. */
  source?: string
}

/** 1.0.8 : avancement relevé par le runner pendant l'analyse. */
export interface LiveModule {
  id: string
  status: string
  started_at?: string | null
  finished_at?: string | null
  duration_ms?: number
  results?: number
  error?: { code: string, class: string }
  /** 1.1.8 : sortie reprise d'une analyse identique (V4). */
  reused?: boolean
}
export interface LiveProgress {
  phase: 'source' | 'modules' | null
  updated_at: string | null
  modules: LiveModule[]
}

export interface ScanDetail extends ScanSummary {
  gate: string
  plan: {
    source: { kind: string, ref: string, commit: string | null, history: string }
    profile: { slug: string, categories: string[] }
    gate: { slug: string }
    modules: PlanModule[]
    gaps: CoverageGap[]
    timeout_s: number
    created_at: string
  } | null
  coverage: {
    gaps?: CoverageGap[]
    source?: { files: number, bytes: number, skipped: unknown[], workdir?: string, mirror?: string }
    /** 0.6 (contrat 22) : exclusions communes, non analysées (G15). */
    excluded?: { pattern: string, count: number }[]
  } & Record<string, unknown> | null
  verdict_details: Record<string, unknown> | null
  requested_by_username: string | null
  by_api_token: boolean
  queue_position: number | null
  modules: ScanModuleRow[]
  /** 1.0.8 : null hors exécution ou sans relevé du runner. */
  live?: LiveProgress | null
  /** 1.0.8 : catégorie non couverte → modules du catalogue qui la couvriraient. */
  gap_hints?: Record<string, string[]>
}

export const ACTIVE_STATUSES = ['queued', 'dispatched', 'running', 'ingesting']

export function scanStatusColor(status: string): 'neutral' | 'info' | 'success' | 'error' | 'warning' {
  if (status === 'done' || status === 'ok') return 'success'
  if (status === 'error' || status === 'timeout' || status === 'oom' || status === 'invalid-output') return 'error'
  if (status === 'cancelled' || status === 'missing' || status === 'skipped') return 'warning'
  if (status === 'not-applicable') return 'neutral'
  if (status === 'pending' || status === 'queued') return 'neutral'
  return 'info'
}

/** Durée lisible : 850 ms, 12,4 s, 3 min 05 s. */
export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return '—'
  if (ms < 1000) return `${Math.round(ms)} ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`
  const s = Math.floor(ms / 1000)
  return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s`
}

export function verdictColor(verdict: string | null): 'neutral' | 'success' | 'error' | 'warning' {
  if (verdict === 'passed') return 'success'
  if (verdict === 'failed') return 'error'
  if (verdict === 'inconclusive') return 'warning'
  return 'neutral'
}

export function useScanText() {
  const { t, te } = useI18n()
  const { errorMessage } = useApi()
  const label = (space: string, key: string | null | undefined) => (key && te(`scans.${space}.${key}`) ? t(`scans.${space}.${key}`) : (key ?? '—'))
  function scanError(err: unknown): string {
    const code = errorCode(err)
    if (code && te(`scans.errors.${code}`)) return t(`scans.errors.${code}`)
    return errorMessage(err)
  }
  return { label, scanError }
}
