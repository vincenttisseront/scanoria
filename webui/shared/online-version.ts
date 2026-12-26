// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T9 (1.6.18) : version en ligne comparée aux releases du projet. Le module
// online-check relève ce que l'application annonce et l'empreinte de ses
// fichiers publics ; la comparaison se fait ici, à la lecture, car une release
// peut être acceptée après le test. Règle : « validée » demande une preuve ; ce
// qui ne se laisse pas identifier est « inconnu », jamais « conforme ».

export const VERSION_PATH_RE = /^(?!.*\/\.\.?(?:\/|$))\/[A-Za-z0-9._~@+%-][A-Za-z0-9._~@+/%-]{0,298}$/
export const VERSION_KEY_RE = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){0,5}$/
const VALUE_RE = /^[A-Za-z0-9][A-Za-z0-9._+/@-]{0,99}$/
const BLOB_RE = /^[0-9a-f]{40}$/

export const VERSION_KINDS = ['version', 'commit'] as const
/** Où la valeur a été lue ; setting : adresse déclarée par une personne. */
export const VERSION_FROM = ['page', 'header', 'address', 'setting'] as const
export interface Announced { kind: (typeof VERSION_KINDS)[number], value: string, from: (typeof VERSION_FROM)[number], where: string }
export interface VersionReport {
  announced: Announced[]
  files: { url: string, blob: string }[]
  /** Fichiers demandés ; ceux qui manquent dans files n'ont pas été servis. */
  asked: number
  complete: boolean
}

const oneOf = <T extends string>(list: readonly T[], v: unknown): T | null => list.find(x => x === v) ?? null

/** Lecture tolérante du relevé ; null si ce n'en est pas un. */
export function parseVersion(v: unknown): VersionReport | null {
  if (!v || typeof v !== 'object') return null
  const r = v as Record<string, unknown>
  if (!Array.isArray(r.announced) || !Array.isArray(r.files)) return null
  const announced = (r.announced as Record<string, unknown>[]).slice(0, 10).flatMap((a) => {
    const kind = oneOf(VERSION_KINDS, a?.kind)
    const from = oneOf(VERSION_FROM, a?.from)
    if (!kind || !from || typeof a.value !== 'string' || !VALUE_RE.test(a.value)) return []
    return [{ kind, from, value: a.value, where: typeof a.where === 'string' && VERSION_PATH_RE.test(a.where) ? a.where : '/' }]
  })
  const files = (r.files as Record<string, unknown>[]).slice(0, 40).flatMap(f =>
    typeof f?.url === 'string' && VERSION_PATH_RE.test(f.url) && typeof f.blob === 'string' && BLOB_RE.test(f.blob) ? [{ url: f.url, blob: f.blob }] : [])
  const asked = typeof r.asked === 'number' && Number.isInteger(r.asked) ? Math.min(Math.max(r.asked, files.length), 40) : files.length
  return { announced, files, asked, complete: r.complete === true }
}

/** Dossiers servis tels quels ; « static » garde souvent son nom dans l'adresse. */
const ROOTS = new Set(['public', 'wwwroot', 'htdocs', 'public_html', 'webroot'])
/** Noms plus ambigus (« web/public ») : seulement si aucun des premiers n'est dans le chemin. */
const MAYBE_ROOTS = new Set(['static', 'www', 'web'])

/** Adresses où un fichier public du dépôt peut être servi. */
export function servedAt(path: string): string[] {
  const parts = path.split('/')
  const root = parts.findIndex(p => ROOTS.has(p))
  const i = root >= 0 ? root : parts.findIndex(p => MAYBE_ROOTS.has(p))
  if (i < 0 || i === parts.length - 1) return []
  const rest = `/${parts.slice(i + 1).join('/')}`
  return (parts[i] === 'static' ? [`/static${rest}`, rest] : [rest]).filter(u => VERSION_PATH_RE.test(u))
}

export type ReleaseStatus = 'accepted' | 'refused' | 'unscanned'
/** Release du projet, de la plus récente à la plus ancienne ; files null : fichiers publics jamais relevés. */
export interface KnownRelease {
  tag: string
  commit: string
  status: ReleaseStatus
  scan_id: string | null
  at: string | null
  files: [string, string][] | null
}

export const VERSION_STATES = ['validated', 'announced', 'compatible', 'modified', 'older', 'refused', 'unscanned', 'unlisted', 'unknown'] as const
export type VersionState = (typeof VERSION_STATES)[number]
export const VERSION_REASONS = ['no-release', 'no-sign', 'no-index', 'unrelated'] as const

type ReleaseRef = Omit<KnownRelease, 'files'>
export interface VersionVerdict {
  state: VersionState
  /** Pourquoi rien n'a pu être dit (state « unknown »). */
  reason: (typeof VERSION_REASONS)[number] | null
  /** Release reconnue en ligne. */
  release: ReleaseRef | null
  /** Dernière release acceptée du projet. */
  latest: ReleaseRef | null
  /** Releases acceptées plus récentes que celle en ligne. */
  behind: number
  by: 'announced' | 'files' | null
  announced: Announced | null
  /** Commit annoncé différent de celui du tag reconnu. */
  commit_differs: boolean
  /** Fichiers publics comparés à la release reconnue, sinon à la plus proche. */
  compared: number
  changed: string[]
}

const bare = (v: string) => v.toLowerCase().replace(/^[a-z][a-z0-9_]*[-_/@]?(?=\d)/, '')
const isPre = (tag: string) => /-[0-9a-z]*[a-z]/i.test(bare(tag))
const sameVersion = (value: string, tag: string) => value === tag || bare(value) === bare(tag) || bare(value).split('+')[0] === bare(tag)
const sameCommit = (value: string, commit: string) => value.length >= 7 && commit.startsWith(value)

interface Match { same: number, changed: string[] }
function compareFiles(report: VersionReport, files: [string, string][] | null): Match | null {
  if (!files) return null
  const at = new Map<string, string>()
  for (const [path, blob] of files) for (const u of servedAt(path)) if (!at.has(u)) at.set(u, blob)
  const seen = report.files.filter(f => at.has(f.url))
  return { same: seen.filter(f => at.get(f.url) === f.blob).length, changed: seen.filter(f => at.get(f.url) !== f.blob).map(f => f.url) }
}

const ref = (r: KnownRelease | undefined | null): ReleaseRef | null => r ? { tag: r.tag, commit: r.commit, status: r.status, scan_id: r.scan_id, at: r.at } : null

/** releases : de la plus récente à la plus ancienne. */
export function judgeVersion(report: VersionReport, releases: KnownRelease[]): VersionVerdict {
  const accepted = releases.filter(r => r.status === 'accepted')
  const latest = accepted.find(r => !isPre(r.tag)) ?? accepted[0] ?? null
  const matches = new Map(releases.map(r => [r, compareFiles(report, r.files)]))
  const base: VersionVerdict = {
    state: 'unknown', reason: null, release: null, latest: ref(latest), behind: 0, by: null, announced: report.announced[0] ?? null,
    commit_differs: false, compared: 0, changed: [],
  }
  if (!releases.length) return { ...base, reason: 'no-release' }

  const place = (r: KnownRelease, by: 'announced' | 'files', good: 'validated' | 'announced' | 'compatible', extra: Partial<VersionVerdict> = {}): VersionVerdict => {
    const m = matches.get(r)
    const newer = accepted.filter(a => releases.indexOf(a) < releases.indexOf(r) && (!isPre(a.tag) || a === latest)).length
    const out = { ...base, release: ref(r), by, behind: newer, compared: m ? m.same + m.changed.length : 0, changed: m?.changed ?? [], ...extra }
    const state: VersionState = r.status === 'refused'
      ? 'refused'
      : r.status === 'unscanned'
        ? 'unscanned'
        : newer ? 'older' : out.changed.length || out.commit_differs ? 'modified' : good
    return { ...out, state }
  }

  // 1. Ce que l'application annonce : un commit reconnu l'emporte sur un numéro.
  const commits = report.announced.filter(a => a.kind === 'commit')
  for (const a of [...commits, ...report.announced.filter(x => x.kind === 'version')]) {
    const r = releases.find(x => a.kind === 'commit' ? sameCommit(a.value, x.commit) : sameVersion(a.value, x.tag))
    // Une annonce est une déclaration : sans fichier public pour l'appuyer, l'écran dit que c'est l'application qui le dit.
    if (r) return place(r, 'announced', matches.get(r)?.same ? 'validated' : 'announced', { announced: a, commit_differs: a.kind === 'version' && commits.length > 0 })
  }

  // 2. Ses fichiers publics, comparés à chaque release dont ils ont été relevés.
  const indexed = releases.flatMap((r) => {
    const m = matches.get(r)
    return m && m.same + m.changed.length ? [{ r, m }] : []
  })
  const exact = indexed.filter(x => !x.m.changed.length)
  const declared = report.announced.find(a => a.from === 'setting')
  if (declared) return { ...base, state: 'unlisted', by: 'announced', announced: declared }
  if (exact.length) {
    // Plusieurs releases aux mêmes fichiers : la dernière acceptée d'abord, et rien n'est prouvé.
    const pick = exact.find(x => x.r === latest) ?? exact.find(x => x.r.status === 'accepted') ?? exact[0]!
    const known = releases.every(r => r.files !== null) && releases.length > 1
    // Relevé incomplet, ou plus de fichiers introuvables que servis : pas une preuve non plus.
    const wide = report.complete && report.files.length * 2 >= report.asked
    return place(pick.r, 'files', known && wide && exact.length === 1 ? 'validated' : 'compatible')
  }
  const near = indexed.filter(x => x.m.same > 0).sort((a, b) => a.m.changed.length - b.m.changed.length)[0]
  if (near) return { ...base, state: 'modified', by: 'files', release: ref(near.r), compared: near.m.same + near.m.changed.length, changed: near.m.changed }
  if (report.announced[0]) return { ...base, state: 'unlisted', by: 'announced' }
  if (indexed.length) return { ...base, reason: 'unrelated', compared: indexed[0]!.m.changed.length }
  return { ...base, reason: releases.some(r => r.files) ? 'no-sign' : 'no-index' }
}

/** Réglage : adresse où l'application annonce sa version, et clé si la réponse est du JSON. */
export interface VersionSource { path: string, key: string | null }
