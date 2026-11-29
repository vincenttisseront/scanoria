// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I21 (0.9) : documentation embarquée (docs/*.md du dépôt, déposée sur
// l'appliance dans /usr/share/scanoria/docs par build.sh), découpée en
// sections et indexée hors ligne pour une recherche lexicale (BM25). Le
// classement par embeddings, quand un modèle d'embedding existe, est fait
// ensuite par scanoria-ai sur les candidates retenues ici. Aucun appel réseau.

import { closeSync, constants, existsSync, fstatSync, openSync, statSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

export interface DocSection {
  file: string
  /** Ancre stable de la section (titre normalisé, unique dans le fichier). */
  anchor: string
  heading: string
  text: string
}

export interface DocIndex {
  dir: string | null
  sections: DocSection[]
  /** Fréquence documentaire de chaque terme. */
  df: Map<string, number>
  terms: Map<string, number>[]
  avgLen: number
}

export const DOC_FILE_RE = /^[A-Z0-9][A-Za-z0-9_-]{0,63}\.md$/
const MAX_SECTION = 1600
const MAX_FILE_BYTES = 512 * 1024

const STOP = new Set(('les des une est pas que qui dans par pour sur avec sans aux ses son sont tout plus mais elle ils ont été '
  + 'the and for are with that this from not but you your all can was were has have its into how what when where which why who '
  + 'comment quoi quel quelle quels quelles est-ce faire fait peut').split(' '))

/** Termes d'un texte : minuscules, sans accents, trois caractères au moins, mots vides écartés. */
export function tokenize(text: string): string[] {
  return (text.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().match(/[a-z0-9][a-z0-9_.-]{1,40}[a-z0-9]/g) ?? [])
    .filter(t => !STOP.has(t))
}

export function slugify(heading: string): string {
  return heading.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').split('-').filter(Boolean).join('-').slice(0, 60) || 'section'
}

/** Titre Markdown (#, ##, ###) d'une ligne, sans les # de fin ; analysé sans expression ambiguë. */
function headingOf(line: string): string | null {
  const m = /^(#{1,3})[ \t](.*)$/.exec(line)
  if (!m) return null
  let text = m[2]!.trim()
  while (text.endsWith('#')) text = text.slice(0, -1)
  text = text.trim()
  return text || null
}

/** Sections d'un fichier Markdown : une par titre (#, ##, ###), découpées au-delà de MAX_SECTION. */
export function splitMarkdown(file: string, md: string): DocSection[] {
  const out: DocSection[] = []
  const used = new Map<string, number>()
  let heading = file.replace(/\.md$/, '')
  let lines: string[] = []
  let inFence = false
  const flush = () => {
    const body = lines.join('\n').replace(/\n{3,}/g, '\n\n').trim()
    lines = []
    if (!body) return
    const base = slugify(heading)
    const k = used.get(base) ?? 0
    used.set(base, k + 1)
    const anchor = k ? `${base}-${k}` : base
    for (let i = 0, part = 0; i < body.length; i += MAX_SECTION, part++) {
      out.push({ file, anchor: part ? `${anchor}.${part}` : anchor, heading, text: body.slice(i, i + MAX_SECTION) })
    }
  }
  for (const line of md.replace(/\r\n?/g, '\n').split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) inFence = !inFence
    const h = inFence ? null : headingOf(line)
    if (h) {
      flush()
      heading = h.replace(/[*_`]/g, '').slice(0, 150)
      continue
    }
    lines.push(line)
  }
  flush()
  return out
}

/** Dossier de la documentation : NUXT_DOCS_DIR, celui de l'appliance, puis celui du dépôt (développement). */
export function docsDir(env: NodeJS.ProcessEnv = process.env): string | null {
  const candidates = [env.NUXT_DOCS_DIR, '/usr/share/scanoria/docs', resolve(process.cwd(), '../docs'), resolve(process.cwd(), 'docs')]
  return candidates.find((d): d is string => !!d && existsSync(d) && statSync(d).isDirectory()) ?? null
}

/**
 * Un fichier de documentation lu par un seul descripteur (contrôle et lecture
 * portent sur le même fichier, sans course), sans suivre de lien symbolique ;
 * null si ce n'est pas un fichier ordinaire ou s'il est trop gros.
 */
function readDoc(path: string): string | null {
  let fd: number
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW)
  }
  catch {
    return null
  }
  try {
    const st = fstatSync(fd)
    if (!st.isFile() || st.size > MAX_FILE_BYTES) return null
    return readFileSync(fd, 'utf8')
  }
  finally {
    closeSync(fd)
  }
}

export function buildIndex(dir: string | null): DocIndex {
  const sections: DocSection[] = []
  if (dir) {
    const files = readdirSync(dir).filter(f => DOC_FILE_RE.test(f)).sort((a, b) => (a < b ? -1 : Number(a > b)))
    for (const f of files) {
      const text = readDoc(join(dir, f))
      if (text !== null) sections.push(...splitMarkdown(f, text))
    }
  }
  const terms = sections.map((s) => {
    const m = new Map<string, number>()
    // Le titre compte double : il résume la section.
    for (const t of [...tokenize(s.heading), ...tokenize(s.heading), ...tokenize(s.text)]) m.set(t, (m.get(t) ?? 0) + 1)
    return m
  })
  const df = new Map<string, number>()
  for (const m of terms) for (const t of m.keys()) df.set(t, (df.get(t) ?? 0) + 1)
  const lens = terms.map(m => [...m.values()].reduce((a, b) => a + b, 0))
  const avgLen = lens.length ? lens.reduce((a, b) => a + b, 0) / lens.length : 1
  return { dir, sections, df, terms, avgLen }
}

let cached: { at: number, index: DocIndex } | undefined

/** Index en mémoire, reconstruit au plus toutes les dix minutes (la documentation change avec la version). */
export function docIndex(maxAgeMs = 600_000): DocIndex {
  if (!cached || Date.now() - cached.at > maxAgeMs) cached = { at: Date.now(), index: buildIndex(docsDir()) }
  return cached.index
}

export function setDocIndex(index: DocIndex | null): void {
  cached = index ? { at: Date.now(), index } : undefined
}

/** BM25 (k1 1,2, b 0,75) : sections les plus pertinentes, score strictement positif. */
export function searchDocs(index: DocIndex, query: string, limit: number): DocSection[] {
  const q = [...new Set(tokenize(query))]
  if (!q.length || !index.sections.length) return []
  const n = index.sections.length
  const scored = index.terms.map((m, i) => {
    const len = [...m.values()].reduce((a, b) => a + b, 0)
    let score = 0
    for (const t of q) {
      const f = m.get(t)
      if (!f) continue
      const idf = Math.log(1 + (n - index.df.get(t)! + 0.5) / (index.df.get(t)! + 0.5))
      score += idf * (f * 2.2) / (f + 1.2 * (0.25 + 0.75 * len / index.avgLen))
    }
    return { i, score }
  })
  return scored.filter(s => s.score > 0).sort((a, b) => b.score - a.score || a.i - b.i).slice(0, limit).map(s => index.sections[s.i]!)
}

export function findSection(index: DocIndex, file: string, anchor: string): DocSection | null {
  return index.sections.find(s => s.file === file && s.anchor === anchor) ?? null
}

export function docUrl(s: Pick<DocSection, 'file' | 'anchor'>): string {
  return `/docs/${s.file}#${s.anchor}`
}
