// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 (0.9, chantier C, contrat 46) : contrôle et application d'un diff unifié
// proposé par IA. Même algorithme et mêmes bornes que le runner root
// (src/rootfs/usr/lib/scanoria/py/scanoria/patch.py), mêmes jeux d'essai
// (tests/fixtures/patch-cases.json) : la console refuse avant de déposer, le
// runner revalide avant d'appliquer, et la PR brouillon reprend exactement
// les octets vérifiés.
// - Modification de fichiers EXISTANTS seulement (ni création, ni
//   suppression, ni renommage, ni mode, ni lien, ni sous-module, ni binaire).
// - 64 Kio, 5 fichiers, 50 blocs au plus ; chemins relatifs sûrs, hors .git.
// - Fichier d'exceptions d'un outil : jamais ; fichier de CI, de
//   verrouillage ou de configuration d'un outil : seulement le fichier du
//   résultat.
// - Aucune exception en ligne ajoutée (« nosec », « nosemgrep »…), aucun
//   fichier vidé : un correctif qui cache le résultat est rejeté.

import { createHash } from 'node:crypto'

export const MAX_DIFF_BYTES = 64 * 1024
export const MAX_FILES = 5
export const MAX_HUNKS = 50
export const MAX_FILE_BYTES = 1 << 20

export type DiffErrorCode = 'E_PATCH_INVALID' | 'E_PATCH_APPLY'

export class DiffError extends Error {
  readonly code: DiffErrorCode
  // Sans propriété de paramètre : le module se charge aussi sous node --experimental-strip-types (b43).
  constructor(code: DiffErrorCode, message: string) {
    super(message.slice(0, 500))
    this.code = code
    this.name = 'DiffError'
  }
}

const bad = (message: string): never => {
  throw new DiffError('E_PATCH_INVALID', message)
}

const FORBIDDEN_HEADERS = ['new file mode', 'deleted file mode', 'old mode', 'new mode', 'similarity index',
  'dissimilarity index', 'rename from', 'rename to', 'copy from', 'copy to', 'GIT binary patch', 'Binary files', 'literal ', 'delta ']

export const CI_RE = /(^|\/)\.github\/workflows\/[^/]+$|(^|\/)\.github\/actions\/.+$|(^|\/)action\.ya?ml$|(^|\/)\.forgejo\/workflows\/[^/]+$|(^|\/)\.gitea\/workflows\/[^/]+$|(^|\/)\.gitlab-ci\.ya?ml$|(^|\/)Jenkinsfile$|(^|\/)\.woodpecker(\.ya?ml|\/[^/]+)$|(^|\/)\.drone\.ya?ml$|(^|\/)\.circleci\/[^/]+$|(^|\/)azure-pipelines\.ya?ml$|(^|\/)\.tekton\/[^/]+$/
export const LOCK_RE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock|requirements[^/]*\.lock|Gemfile\.lock|Cargo\.lock|go\.sum|composer\.lock|packages\.lock\.json|gradle\.lockfile|mix\.lock|pubspec\.lock|Package\.resolved|flake\.lock|\.terraform\.lock\.hcl)$/
export const EXCEPTION_FILE_RE = /(^|\/)(\.gitleaksignore|\.trivyignore(\.yaml)?|\.semgrepignore|\.opengrepignore|\.scanoria\.ya?ml|\.snyk|CODEOWNERS|\.gitattributes|\.gitmodules|\.gitignore|\.eslintignore|\.kics\/.*|\.semgrep\/.*)$/
export const TOOL_CONFIG_RE = /(^|\/)(\.gitleaks\.toml|trivy\.ya?ml|\.semgrep\.ya?ml|\.checkov\.ya?ml|\.bandit|bandit\.ya?ml|\.hadolint\.ya?ml|\.shellcheckrc|osv-scanner\.toml|sonar-project\.properties|kics\.config|\.kics\.ya?ml|\.zizmor\.ya?ml|zizmor\.ya?ml|\.grype\.ya?ml|\.opengrep\.ya?ml|\.pre-commit-config\.ya?ml|setup\.cfg|tox\.ini|\.flake8|pyproject\.toml|\.eslintrc[^/]*|\.yamllint[^/]*|\.tflint\.hcl)$/
export const SUPPRESS_RE = /nosec|nosemgrep|noqa|nolint|NOSONAR|gitleaks:allow|trivy:ignore|checkov:skip|kics-scan|hadolint\s+ignore|shellcheck\s+disable|tfsec:ignore|bandit:\s*skip|eslint-disable|@SuppressWarnings|noinspection|lgtm\[|codeql\[|semgrep:\s*ignore|zizmor:\s*ignore|scanoria[:-]ignore|pragma:\s*allowlist|detect-secrets|type:\s*ignore/i

const HUNK_RE = /^@@ -(\d{1,7})(?:,(\d{1,7}))? \+(\d{1,7})(?:,(\d{1,7}))? @@/
const NO_EOL = '\\ No newline at end of file'

export interface Hunk {
  oldStart: number
  oldLines: string[]
  newLines: string[]
  oldEol: boolean
  newEol: boolean
}

export interface FilePatch {
  path: string
  hunks: Hunk[]
  /** Lignes ajoutées (contrôles propres aux fichiers de CI). */
  added: string[]
}

/** Caractères de contrôle et de direction (bidi), invisibles à la relecture : interdits dans les lignes ajoutées. */
// eslint-disable-next-line no-control-regex -- liste explicite des caractères refusés
export const CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/
/** Fichier de CI corrigé : rien qui télécharge ou exécute du code, lise un secret (la PR brouillon déclenche la CI). */
export const CI_DANGER_RE = /\b(curl|wget|ncat|socat|nc)\b|\|\s*(ba|z|da)?sh\b|\bsecrets\s*[.[]|\bGITHUB_TOKEN\b|\bbase64\s+(-d|--decode)\b|\beval\b|\bpip3?\s+install\b|\bnpm\s+(i|install|exec)\b|\bnpx\b/i
const USES_RE = /^\s*-?\s*uses\s*:\s*['"]?([^'"\s#]+)/
const PINNED_RE = /^(\.\/.*|[^@\s]+@[0-9a-f]{40})$/

/** Chemin relatif sûr du dépôt, sinon DiffError. */
export function safePath(p: string): string {
  // eslint-disable-next-line no-control-regex
  if (!p || p.length > 1024 || p.startsWith('/') || p.includes('\\') || p.includes('//') || /[\u0000-\u001F\u007F]/.test(p)) bad('unsafe path')
  const parts = p.split('/')
  if (parts.some(x => x === '' || x === '.' || x === '..')) bad('unsafe path')
  if (parts.some(x => x.toLowerCase() === '.git')) bad('path inside .git')
  return p
}

function stripPrefix(s: string, prefix: string): string {
  if (!s.startsWith(prefix)) bad('unexpected file header')
  const rest = s.slice(prefix.length)
  if (rest.startsWith('"')) bad('quoted path')
  return rest.split('\t', 1)[0]!
}

/** Lecture stricte d'un diff unifié. */
export function parseDiff(diff: string): FilePatch[] {
  if (typeof diff !== 'string') bad('diff is not text')
  if (Buffer.byteLength(diff, 'utf8') > MAX_DIFF_BYTES) bad('diff too large')
  if (diff.includes('\0')) bad('binary diff')
  const lines = diff.split('\n')
  if (lines.length && lines[lines.length - 1] === '') lines.pop()
  const files: FilePatch[] = []
  let cur: FilePatch | null = null
  let hunks = 0
  let i = 0
  while (i < lines.length) {
    const ln = lines[i]!
    if (FORBIDDEN_HEADERS.some(h => ln.startsWith(h))) bad(`unsupported change (${ln.split(' ', 1)[0]!.slice(0, 20)})`)
    if (ln.startsWith('diff --git ') || ln.startsWith('index ') || ln.startsWith('diff ')) {
      if (ln.startsWith('index ') && / (120000|160000)$/.test(ln)) bad('symbolic link or submodule')
      i++
      continue
    }
    if (ln.startsWith('--- ')) {
      const next = lines[i + 1]
      if (next === undefined || !next.startsWith('+++ ')) bad('missing +++ header')
      const oldH = ln.slice(4)
      const newH = next!.slice(4)
      if (oldH.split('\t', 1)[0] === '/dev/null' || newH.split('\t', 1)[0] === '/dev/null') bad('file creation or deletion')
      const a = oldH.startsWith('a/') ? stripPrefix(oldH, 'a/') : stripPrefix(oldH, '')
      const b = newH.startsWith('b/') ? stripPrefix(newH, 'b/') : stripPrefix(newH, '')
      if (a !== b) bad('rename')
      const path = safePath(b)
      if (files.some(f => f.path === path)) bad('file listed twice')
      cur = { path, hunks: [], added: [] }
      files.push(cur)
      if (files.length > MAX_FILES) bad('too many files')
      i += 2
      continue
    }
    const m = HUNK_RE.exec(ln)
    if (m) {
      if (!cur) bad('hunk before file header')
      if (++hunks > MAX_HUNKS) bad('too many hunks')
      const oStart = Number(m[1])
      const oN = m[2] !== undefined ? Number(m[2]) : 1
      const nN = m[4] !== undefined ? Number(m[4]) : 1
      const h: Hunk = { oldStart: oStart, oldLines: [], newLines: [], oldEol: true, newEol: true }
      i++
      let last: string | null = null
      while (i < lines.length && (h.oldLines.length < oN || h.newLines.length < nN || lines[i] === NO_EOL)) {
        const b = lines[i]!
        if (b === NO_EOL) {
          if (last === ' ' || last === '-') h.oldEol = false
          if (last === ' ' || last === '+') h.newEol = false
          i++
          continue
        }
        const tag = b ? b[0] : ' '
        const body = b ? b.slice(1) : ''
        if (tag === ' ') {
          h.oldLines.push(body)
          h.newLines.push(body)
        }
        else if (tag === '-') h.oldLines.push(body)
        else if (tag === '+') {
          if (SUPPRESS_RE.test(body)) bad('added line carries an inline suppression')
          if (CONTROL_RE.test(body.replace(/\r$/, ''))) bad('added line carries a control or bidirectional character')
          h.newLines.push(body)
          cur!.added.push(body)
        }
        else bad('malformed hunk line')
        last = tag!
        i++
      }
      if (h.oldLines.length !== oN || h.newLines.length !== nN) bad('hunk line counts do not match its header')
      if (!h.oldLines.length && oStart === 0 && !h.newLines.length) bad('empty hunk')
      if (sameLines(h.oldLines, h.newLines) && h.oldEol === h.newEol) bad('hunk changes nothing')
      cur!.hunks.push(h)
      continue
    }
    if (ln.trim() === '') {
      i++
      continue
    }
    bad('unexpected line outside a hunk')
  }
  if (!files.length || files.some(f => !f.hunks.length)) bad('diff modifies nothing')
  return files
}

function sameLines(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((x, k) => x === b[k])
}

/** Bornes du contrat 46 ; rend les fichiers lus. */
export function checkDiff(diff: string, targetPath: string | null): FilePatch[] {
  const files = parseDiff(diff)
  for (const f of files) {
    if (EXCEPTION_FILE_RE.test(f.path)) bad(`exception or Git metadata file ${f.path} cannot be changed`)
    if ((CI_RE.test(f.path) || LOCK_RE.test(f.path) || TOOL_CONFIG_RE.test(f.path)) && f.path !== targetPath) {
      bad(`CI, lock or tool configuration file ${f.path} is outside the fix`)
    }
    if (CI_RE.test(f.path)) {
      for (const body of f.added) {
        if (CI_DANGER_RE.test(body)) bad('added CI line downloads or runs code, or reads a secret')
        const m = USES_RE.exec(body)
        if (m && !PINNED_RE.test(m[1]!)) bad('added CI step uses an action not pinned by commit')
      }
    }
  }
  return files
}

function split(text: string): { lines: string[], eol: boolean } {
  if (text === '') return { lines: [], eol: true }
  const eol = text.endsWith('\n')
  const lines = text.split('\n')
  if (eol) lines.pop()
  return { lines, eol }
}

/** Position de chaque bloc dans le fichier d'origine (au plus près de la ligne annoncée). */
function locate(lines: string[], hunks: Hunk[]): number[] {
  const at: number[] = []
  let pos = 0
  for (const h of hunks) {
    const want = h.oldLines.length ? Math.max(0, h.oldStart - 1) : h.oldStart
    let found: number | null = null
    for (let d = 0; d <= lines.length && found === null; d++) {
      for (const cand of d ? [want - d, want + d] : [want]) {
        if (cand < pos || cand + h.oldLines.length > lines.length) continue
        if (sameLines(lines.slice(cand, cand + h.oldLines.length), h.oldLines)) {
          found = cand
          break
        }
      }
    }
    if (found === null) throw new DiffError('E_PATCH_APPLY', 'a hunk does not apply to the analysed commit')
    at.push(found)
    pos = found + h.oldLines.length
  }
  return at
}

/** Nouveau contenu d'un fichier ; DiffError si un bloc ne s'applique pas exactement. */
export function applyText(text: string, hunks: Hunk[]): string {
  const { lines, eol: eol0 } = split(text)
  let eol = eol0
  const at = locate(lines, hunks)
  const out: string[] = []
  let pos = 0
  hunks.forEach((h, k) => {
    const found = at[k]!
    const touchesEnd = found + h.oldLines.length === lines.length
    if (!h.oldEol && !(touchesEnd && !eol0)) throw new DiffError('E_PATCH_APPLY', 'end of file does not match the hunk')
    out.push(...lines.slice(pos, found), ...h.newLines)
    pos = found + h.oldLines.length
    if (touchesEnd) eol = h.newEol
  })
  out.push(...lines.slice(pos))
  if (!out.length) bad('the fix empties the file')
  return out.join('\n') + (eol ? '\n' : '')
}

/**
 * Correspondance d'une ligne d'origine (1-indexée) dans le fichier corrigé :
 * décalée par les blocs qui la précèdent ; une ligne remplacée par un bloc
 * renvoie l'étendue du bloc corrigé.
 */
export function mapLine(text: string, hunks: Hunk[], line: number): { from: number, to: number } {
  const { lines } = split(text)
  const at = locate(lines, hunks)
  let shift = 0
  for (let k = 0; k < hunks.length; k++) {
    const h = hunks[k]!
    const start = at[k]! + 1
    const end = start + h.oldLines.length - 1
    if (line < start) break
    if (line <= end) {
      const ns = start + shift
      return { from: ns, to: ns + Math.max(0, h.newLines.length - 1) }
    }
    shift += h.newLines.length - h.oldLines.length
  }
  return { from: line + shift, to: line + shift }
}

export function diffSha256(diff: string): string {
  return createHash('sha256').update(diff, 'utf8').digest('hex')
}

export function changedPaths(diff: string): string[] {
  return parseDiff(diff).map(f => f.path)
}

export interface LineEdit {
  /** Lignes d'origine remplacées, 1-indexées, bornes incluses. */
  start: number
  end: number
  /** Nouvelles lignes (sans fin de ligne). */
  lines: string[]
}

/**
 * Diff unifié d'un fichier, construit par la console à partir du vrai
 * contenu et de remplacements de lignes (I4 : le modèle ne rédige jamais de
 * diff). Trois lignes de contexte ; blocs voisins fusionnés.
 */
export function buildUnifiedDiff(path: string, text: string, edits: LineEdit[], context = 3): string {
  safePath(path)
  const { lines, eol } = split(text)
  const sorted = [...edits].sort((a, b) => a.start - b.start)
  let prev = 0
  for (const e of sorted) {
    if (e.start < 1 || e.end < e.start || e.end > lines.length || e.start <= prev) bad('edit outside the file or overlapping')
    if (!e.lines.length && e.end === lines.length && !eol) bad('cannot delete the last line of a file without final newline')
    prev = e.end
  }
  if (!sorted.length) bad('no edit')
  // Groupes d'éditions dont les contextes se touchent.
  const groups: LineEdit[][] = []
  for (const e of sorted) {
    const g = groups[groups.length - 1]
    if (g && e.start - g[g.length - 1]!.end - 1 <= 2 * context) g.push(e)
    else groups.push([e])
  }
  const out = [`--- a/${path}`, `+++ b/${path}`]
  let shift = 0
  for (const g of groups) {
    const from = Math.max(1, g[0]!.start - context)
    const to = Math.min(lines.length, g[g.length - 1]!.end + context)
    const body: { tag: ' ' | '-' | '+', text: string, last: boolean }[] = []
    let cur = from
    for (const e of g) {
      for (; cur < e.start; cur++) body.push({ tag: ' ', text: lines[cur - 1]!, last: cur === lines.length })
      for (let k = e.start; k <= e.end; k++) body.push({ tag: '-', text: lines[k - 1]!, last: k === lines.length })
      e.lines.forEach((l, k) => body.push({ tag: '+', text: l, last: e.end === lines.length && k === e.lines.length - 1 }))
      cur = e.end + 1
    }
    for (; cur <= to; cur++) body.push({ tag: ' ', text: lines[cur - 1]!, last: cur === lines.length })
    const oldN = body.filter(b => b.tag !== '+').length
    const newN = body.filter(b => b.tag !== '-').length
    const newStart = newN ? from + shift : from + shift - 1
    out.push(`@@ -${from},${oldN} +${newStart},${newN} @@`)
    for (const b of body) {
      out.push(b.tag + b.text)
      if (b.last && !eol) out.push(NO_EOL)
    }
    shift += newN - oldN
  }
  return out.join('\n') + '\n'
}
