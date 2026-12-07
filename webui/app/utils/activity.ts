// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Journal d'activité d'une analyse (1.1.8) : mise en forme des étapes du
// runner, étapes de la console (file, relances, ingestion) reconstituées
// depuis l'analyse, et indicateur « en attente de : … depuis … ». Fonctions
// pures (testées sans Nuxt) : la traduction est passée en paramètre.

export type ActivityLevel = 'debug' | 'info' | 'warn' | 'error'

export interface ActivityLine {
  /** Clé de dédoublonnage stable : tentative et numéro de ligne, ou étape de la console. */
  key: string
  ts: string
  lvl: ActivityLevel
  ev: string
  mod?: string
  text?: string
  data?: Record<string, unknown>
  attempt?: number
  /** Étape reconstituée par la console (file, relance, ingestion, fin). */
  console?: boolean
}

export type Translate = (key: string, params?: Record<string, unknown>) => string
export type HasKey = (key: string) => boolean

export interface ActivityText {
  t: Translate
  te: HasKey
  duration: (ms: number | null | undefined) => string
  time: (iso: string) => string
}

/** Sortie d'un conteneur (ligne d'outil), par opposition aux étapes. */
export const isOutput = (l: ActivityLine) => l.ev === 'out' || l.ev === 'source.out'

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const str = (v: unknown): string => (typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : '')
const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(str).filter(Boolean) : [])

export function bytes(n: number | null): string {
  if (n === null) return '?'
  if (n < 1024) return `${n} o`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} Kio`
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} Mio`
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} Gio`
}

/** Raison lisible d'un code d'erreur : texte traduit, sinon message du runner, sinon le code. */
export function reasonText(x: ActivityText, code: unknown, message?: unknown): string {
  const c = str(code)
  const m = str(message)
  if (c && x.te(`codes.${c}`)) return m ? `${x.t(`codes.${c}`)} (${c} : ${m})` : `${x.t(`codes.${c}`)} (${c})`
  if (c && m) return `${m} (${c})`
  return m || c
}

/** Message d'une ligne, dans la langue de la console. */
export function formatLine(x: ActivityText, l: ActivityLine): string {
  if (isOutput(l)) return l.text ?? ''
  const d = l.data ?? {}
  const key = `scans.activity.ev.${l.ev.replace(/[.-]/g, '_')}`
  const p: Record<string, unknown> = { ...d, mod: l.mod ?? '' }
  // Valeurs mises en forme avant traduction.
  if ('duration_ms' in d) p.duration = x.duration(num(d.duration_ms))
  if ('bytes' in d) p.size = bytes(num(d.bytes))
  if ('commit' in d) p.commit = str(d.commit).slice(0, 12) || '?'
  const space = l.ev === 'console.finished' ? 'statuses' : 'moduleStatus'
  if ('status' in d) p.status = x.te(`scans.${space}.${str(d.status)}`) ? x.t(`scans.${space}.${str(d.status)}`) : str(d.status)
  if ('after' in d) p.after = list(d.after).join(', ') || '—'
  if ('keys' in d) p.keys = list(d.keys).map(k => k.replace(/:(\d+)$/, ' ($1)')).join(', ') || '—'
  if ('not_applicable' in d) p.not_applicable = list(d.not_applicable).join(', ') || '—'
  if ('code' in d || 'message' in d) p.reason = reasonText(x, d.code, d.message)
  if ('retry_at' in d) p.retry_at = x.time(str(d.retry_at))
  if (l.ev === 'module.end') {
    const extra: string[] = []
    if (num(d.exit_code) !== null) extra.push(x.t('scans.activity.exitCode', { code: num(d.exit_code) }))
    if (num(d.results) !== null) extra.push(x.t('scans.results', { count: num(d.results) }))
    if (d.code || d.message) extra.push(reasonText(x, d.code, d.message))
    p.extra = extra.length ? ` · ${extra.join(' · ')}` : ''
  }
  if (l.ev === 'console.finished') {
    const extra: string[] = []
    const v = str(d.verdict)
    if (v) extra.push(x.t('scans.activity.verdict', { verdict: x.te(`scans.verdicts.${v}`) ? x.t(`scans.verdicts.${v}`) : v }))
    const failed = list(d.failed)
    if (failed.length) extra.push(x.t('scans.activity.failedModules', { modules: failed.join(', ') }))
    if (d.code || d.message) extra.push(p.reason as string)
    p.extra = extra.length ? ` · ${extra.join(' · ')}` : ''
  }
  if (l.ev === 'source.start') p.ref = str(d.ref) ? ` ${str(d.ref)}` : ''
  if (l.ev === 'source.workdir') p.where = x.t(`scans.activity.workdir.${str(d.workdir) === 'tmpfs' ? 'tmpfs' : 'disk'}`, { size: num(d.size_mb) ?? '?' })
  if (l.ev === 'source.mirror_ready' || l.ev === 'source.done') {
    const m = str(d.mirror || d.state)
    p.mirror = x.te(`scans.activity.mirror.${m}`) ? x.t(`scans.activity.mirror.${m}`) : (m || '—')
  }
  if (l.ev === 'module.run') p.network = x.te(`scans.activity.network.${str(d.network)}`) ? x.t(`scans.activity.network.${str(d.network)}`) : str(d.network)
  if (x.te(key)) return x.t(key, p)
  // Étape inconnue de cette version de la console : code et données brutes, jamais rien de caché.
  const raw = Object.entries(d).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : str(v)}`).join(' ')
  return `${l.ev}${raw ? ` ${raw}` : ''}`
}

/** Analyse vue par la console (sous-ensemble de ScanDetail). */
export interface ActivityScan {
  status: string
  attempt: number
  queued_at: string | null
  started_at: string | null
  finished_at: string | null
  verdict: string | null
  queue_position?: number | null
  error?: { code?: string | null, message?: string | null, class?: string | null, retry_at?: string | null } | null
  live?: { phase: string | null, modules: { id: string, status: string, started_at?: string | null }[] } | null
}

/** Étapes connues de la console seule : mise en file, relance prévue, prise, ingestion, fin. */
export function consoleLines(scan: ActivityScan, runnerLines: ActivityLine[]): ActivityLine[] {
  const out: ActivityLine[] = []
  if (scan.queued_at) out.push({ key: 'c:queued', ts: scan.queued_at, lvl: 'info', ev: 'console.queued', console: true, data: { attempt: scan.attempt } })
  if (scan.error?.retry_at && scan.status === 'queued') {
    out.push({
      key: `c:retry:${scan.attempt}`,
      // Juste après la dernière ligne de la tentative précédente (son heure exacte n'est pas gardée).
      ts: [...runnerLines].reverse().find(l => (l.attempt ?? 0) < scan.attempt)?.ts ?? scan.queued_at ?? new Date(0).toISOString(),
      lvl: 'warn',
      ev: 'console.retry',
      console: true,
      data: { code: scan.error.code ?? null, message: scan.error.message ?? null, retry_at: scan.error.retry_at, attempt: scan.attempt },
    })
  }
  if (scan.started_at && scan.status !== 'queued') {
    out.push({ key: `c:dispatched:${scan.attempt}`, ts: scan.started_at, lvl: 'info', ev: 'console.dispatched', console: true, data: { attempt: scan.attempt } })
  }
  // Relances déjà passées : la tentative suivante a un journal, la précédente s'est arrêtée là.
  const attempts = [...new Set(runnerLines.map(l => l.attempt).filter((a): a is number => typeof a === 'number'))].sort((a, b) => a - b)
  for (const a of attempts.slice(1)) {
    const first = runnerLines.find(l => l.attempt === a)
    if (first) out.push({ key: `c:attempt:${a}`, ts: first.ts, lvl: 'warn', ev: 'console.attempt', console: true, data: { attempt: a } })
  }
  if (scan.status === 'ingesting') {
    const end = [...runnerLines].reverse().find(l => l.ev === 'job.end')
    out.push({ key: 'c:ingesting', ts: end?.ts ?? new Date().toISOString(), lvl: 'info', ev: 'console.ingesting', console: true })
  }
  if (scan.finished_at && !['queued', 'dispatched', 'running', 'ingesting'].includes(scan.status)) {
    // 1.1.27 : « Terminée » veut dire que le runner a fini, pas que tout a marché.
    // La ligne de fin nomme le verdict et les modules en échec de la dernière
    // tentative (un module en erreur rend le verdict non concluant, G13).
    const last = attempts.length ? attempts[attempts.length - 1] : scan.attempt
    const failed = [...new Set(runnerLines
      .filter(l => l.ev === 'module.end' && l.lvl === 'error' && (l.attempt ?? last) === last && l.mod)
      .map(l => l.mod as string))]
    out.push({
      key: 'c:finished',
      ts: scan.finished_at,
      lvl: scan.status === 'error' ? 'error' : (failed.length || scan.verdict === 'inconclusive' || scan.verdict === 'failed') ? 'warn' : 'info',
      ev: 'console.finished',
      console: true,
      data: { status: scan.status, verdict: scan.verdict, failed, code: scan.error?.code ?? null, message: scan.error?.message ?? null },
    })
  }
  return out
}

/** Toutes les lignes, dans l'ordre chronologique (stable pour un même instant). */
export function mergeLines(runner: ActivityLine[], console: ActivityLine[]): ActivityLine[] {
  // Horodatages calculés une fois (jusqu'à 20 000 lignes, relu chaque seconde).
  const all = [...runner.map((l, i) => ({ l, i, t: Date.parse(l.ts) })), ...console.map((l, i) => ({ l, i: 1_000_000 + i, t: Date.parse(l.ts) }))]
  all.sort((a, b) => (a.t - b.t) || (a.i - b.i))
  return all.map(x => x.l)
}

export interface Waiting {
  /** Ce que l'analyse attend (déjà traduit). */
  what: string
  /** Depuis quand (ISO), si connu. */
  since: string | null
}

/**
 * « En attente de : X depuis N s » : jamais d'analyse active sans explication.
 * runner : lignes du runner de la tentative en cours, dans l'ordre.
 */
export function waitingFor(x: ActivityText, scan: ActivityScan, runner: ActivityLine[], nowMs: number): Waiting | null {
  const active = ['queued', 'dispatched', 'running', 'ingesting'].includes(scan.status)
  if (!active) return null
  const cur = runner.filter(l => l.attempt === undefined || l.attempt === scan.attempt)
  const last = cur[cur.length - 1]
  if (scan.status === 'queued') {
    const at = scan.error?.retry_at ? Date.parse(scan.error.retry_at) : Number.NaN
    if (Number.isFinite(at) && at > nowMs) {
      return { what: x.t('scans.activity.wait.retry', { at: x.time(scan.error!.retry_at!), reason: reasonText(x, scan.error?.code, scan.error?.message) }), since: null }
    }
    return {
      what: scan.queue_position ? x.t('scans.activity.wait.queuePosition', { position: scan.queue_position }) : x.t('scans.activity.wait.queue'),
      since: scan.queued_at,
    }
  }
  if (scan.status === 'ingesting') return { what: x.t('scans.activity.wait.ingesting'), since: [...cur].reverse().find(l => l.ev === 'job.end')?.ts ?? null }
  if (!last) return { what: x.t('scans.activity.wait.runner'), since: scan.started_at }
  if (last.ev === 'job.end') return { what: x.t('scans.activity.wait.ingesting'), since: last.ts }
  // Modules en cours : les plus anciens d'abord, avec leur dernière sortie.
  const running = new Map<string, string>()
  const ended = new Set<string>()
  for (const l of cur) {
    if (!l.mod) continue
    if (l.ev === 'module.run' || l.ev === 'module.prepare') running.set(l.mod, running.get(l.mod) ?? l.ts)
    if (l.ev === 'module.end') {
      running.delete(l.mod)
      ended.add(l.mod)
    }
  }
  if (running.size) {
    const [first] = [...running.entries()].sort((a, b) => Date.parse(a[1]) - Date.parse(b[1]))
    const mods = [...running.keys()]
    const lastOut = [...cur].reverse().find(l => l.mod && running.has(l.mod) && isOutput(l))
    const quiet = lastOut ? x.t('scans.activity.wait.lastOutput', { time: x.duration(nowMs - Date.parse(lastOut.ts)) }) : x.t('scans.activity.wait.noOutput')
    return { what: x.t('scans.activity.wait.modules', { modules: mods.join(', '), count: mods.length, quiet }), since: first![1] }
  }
  // Modules qui attendent de la place ou d'autres modules, sans module en cours.
  const waits = cur.filter(l => l.mod && !ended.has(l.mod) && !running.has(l.mod) && (l.ev === 'module.wait_resources' || l.ev === 'module.wait_dependencies'))
  const res = waits.find(l => l.ev === 'module.wait_resources')
  if (res) return { what: x.t('scans.activity.wait.resources', { mod: res.mod }), since: res.ts }
  const sourceDone = cur.some(l => l.ev === 'source.done' || l.ev === 'modules.start')
  if (!sourceDone && cur.some(l => l.ev === 'source.start')) {
    const lock = [...cur].reverse().find(l => l.ev.startsWith('source.'))
    if (lock?.ev === 'source.mirror_lock') return { what: x.t('scans.activity.wait.mirrorLock'), since: lock.ts }
    if (lock?.ev === 'source.wait_resources') return { what: x.t('scans.activity.wait.sourceResources'), since: lock.ts }
    const lastOut = [...cur].reverse().find(l => l.ev === 'source.out')
    const start = cur.find(l => l.ev === 'source.start')
    const quiet = lastOut ? x.t('scans.activity.wait.lastOutput', { time: x.duration(nowMs - Date.parse(lastOut.ts)) }) : x.t('scans.activity.wait.noOutput')
    return { what: x.t('scans.activity.wait.source', { quiet }), since: start?.ts ?? null }
  }
  return { what: x.t('scans.activity.wait.next', { ev: formatLine(x, last) }), since: last.ts }
}

/** Texte brut du journal (copie, téléchargement) : une ligne par étape, horodatée en UTC. */
export function toPlainText(x: ActivityText, lines: ActivityLine[]): string {
  return lines.map((l) => {
    const who = l.mod ?? (l.console ? 'console' : l.ev.startsWith('source.') ? 'source' : 'runner')
    return `${l.ts} ${l.lvl.toUpperCase().padEnd(5)} [${who}] ${formatLine(x, l)}`
  }).join('\n') + (lines.length ? '\n' : '')
}

/** Dernière raison connue par module (fin ou exclusion) : affichée en clair dans le plan. */
export function moduleReasons(x: ActivityText, lines: ActivityLine[]): Map<string, string> {
  const out = new Map<string, string>()
  for (const l of lines) {
    if (!l.mod || (l.ev !== 'module.end' && l.ev !== 'module.excluded')) continue
    const d = l.data ?? {}
    if (d.code || d.message) out.set(l.mod, reasonText(x, d.code, d.message))
    else out.delete(l.mod)
  }
  return out
}
