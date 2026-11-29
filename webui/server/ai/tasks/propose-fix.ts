// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 (0.9, chantier C), correctif proposé (propose-fix) : pour un résultat
// SAST, IaC, Dockerfile ou workflow, le modèle propose des REMPLACEMENTS DE
// LIGNES dans l'extrait du fichier joint par la console, jamais un diff
// écrit à la main : la console construit elle-même le diff unifié à partir
// du vrai fichier (server/remediation/fix.ts), ce qui ne dépend d'aucun
// modèle en particulier. Le correctif n'est qu'une proposition :
// - il n'est montré comme correctif qu'après vérification par le scanner
//   concerné, rejoué dans un conteneur jetable (contrat 46) ;
// - aucune exception en ligne (« nosec »…), aucun caractère de contrôle ni
//   de sens d'écriture (Trojan Source), seulement des lignes de l'extrait ;
// - l'IA ne décide rien : ni statut de tri, ni fusion ; la PR est brouillon.
//
// Sujet « finding » ; contexte joint par la console (CONTEXT_REQUIRED) : le
// chemin, la première ligne et les lignes de l'extrait, masquées (un secret
// n'en sort jamais : un résultat de secrets n'a jamais de correctif IA).

import { createHash } from 'node:crypto'
import { z } from 'zod'
import { redactText } from '../redact'
import { sanitizeText } from '../sanitize'
import { findingInput, findingRow, isSecretRow, text, type FindingInput, type TaskDefinition } from '../task-kit'

/** Catégories pour lesquelles un correctif est proposé (SCA : Renovate, H8). */
export const FIX_CATEGORIES = ['sast', 'iac', 'ci', 'lint', 'container'] as const
export const MAX_EXCERPT_LINES = 160
export const MAX_EXCERPT_BYTES = 12_000
export const MAX_EDITS = 5
export const MAX_REPLACEMENT = 4_000
// eslint-disable-next-line no-control-regex
const FORBIDDEN_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/

export const FixContext = z.strictObject({
  path: z.string().min(1).max(1024),
  first_line: z.number().int().min(1).max(10_000_000),
  lines: z.array(z.string().max(2_000)).min(1).max(MAX_EXCERPT_LINES),
  /** Empreinte de l'extrait NON masqué : la console vérifie que le fichier n'a pas changé. */
  excerpt_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  language: z.string().regex(/^[a-z][a-z0-9+#-]{0,31}$/).nullable(),
  /** Analyse dont le commit a été lu (jamais envoyée au modèle) : base de la vérification. */
  scan_id: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/),
})
export type FixContext = z.infer<typeof FixContext>

/** Contexte accepté : revalidé, remasqué, borné. */
export function boundFixContext(context: unknown): FixContext | null {
  const parsed = FixContext.safeParse(context)
  if (!parsed.success) return null
  const lines = parsed.data.lines.map(l => redactText(l).text.slice(0, 2_000))
  if (Buffer.byteLength(lines.join('\n'), 'utf8') > MAX_EXCERPT_BYTES) return null
  return { ...parsed.data, path: parsed.data.path.slice(0, 1024), lines }
}

/** Empreinte d'un extrait (lignes jointes par « \n »). */
export function excerptSha256(lines: string[]): string {
  return createHash('sha256').update(lines.join('\n'), 'utf8').digest('hex')
}

export interface ProposeFixInput {
  finding: Pick<FindingInput, 'tool' | 'rule_id' | 'category' | 'severity' | 'title' | 'message' | 'path' | 'start_line' | 'end_line' | 'cwe'>
  file: { path: string, language: string | null, first_line: number, lines: string[] }
}

const Edit = z.strictObject({
  start_line: z.number().int().min(1),
  end_line: z.number().int().min(1),
  replacement: z.string().max(MAX_REPLACEMENT),
})
export const ProposeFixOutput = z.strictObject({
  summary: z.string().min(1).max(600),
  confidence: z.enum(['low', 'medium', 'high']),
  edits: z.array(Edit).min(1).max(MAX_EDITS),
})
export type ProposeFixOutput = z.infer<typeof ProposeFixOutput>

/** Contrôles déterministes d'une proposition, avant tout diff : false = sortie rejetée. */
export function editsAcceptable(out: ProposeFixOutput, input: ProposeFixInput): boolean {
  const first = input.file.first_line
  const last = first + input.file.lines.length - 1
  let prevEnd = first - 1
  const SUPPRESS = /nosec|nosemgrep|noqa|nolint|NOSONAR|gitleaks:allow|trivy:ignore|checkov:skip|kics-scan|hadolint\s+ignore|shellcheck\s+disable|tfsec:ignore|bandit:\s*skip|eslint-disable|@SuppressWarnings|noinspection|semgrep:\s*ignore|zizmor:\s*ignore|scanoria[:-]ignore|pragma:\s*allowlist|type:\s*ignore/i
  for (const e of [...out.edits].sort((a, b) => a.start_line - b.start_line)) {
    if (e.end_line < e.start_line || e.start_line < first || e.end_line > last || e.start_line <= prevEnd) return false
    if (FORBIDDEN_CHARS_RE.test(e.replacement) || SUPPRESS.test(e.replacement) || e.replacement.includes('***')) return false
    const original = input.file.lines.slice(e.start_line - first, e.end_line - first + 1)
    // Une ligne masquée (secret supposé) ne peut pas être réécrite : son vrai contenu n'a pas été vu.
    if (original.some(l => l.includes('***'))) return false
    if (original.join('\n') === e.replacement.replace(/\n$/, '')) return false
    prevEnd = e.end_line
  }
  return true
}

export const proposeFix: TaskDefinition<ProposeFixInput, ProposeFixOutput> = {
  kind: 'propose-fix',
  subjectType: 'finding',
  timeoutMs: 240_000,
  async load(db, ctx) {
    const c = boundFixContext(ctx.context)
    if (!c) return null
    const f = await findingRow(db, ctx)
    if (!f || isSecretRow(f) || !(FIX_CATEGORIES as readonly string[]).includes(String(f.category))) return null
    if (typeof f.path !== 'string' || f.path !== c.path) return null
    const fi = findingInput(f)
    return {
      finding: { tool: fi.tool, rule_id: fi.rule_id, category: fi.category, severity: fi.severity, title: fi.title, message: fi.message,
        path: fi.path, start_line: fi.start_line, end_line: fi.end_line, cwe: fi.cwe },
      file: { path: c.path, language: c.language, first_line: c.first_line, lines: c.lines },
    }
  },
  instruction: locale => locale === 'fr'
    ? 'Propose le correctif MINIMAL de ce résultat dans le fichier joint (file.lines, la première ligne porte le numéro file.first_line). Réponds par des remplacements de lignes : edits[] avec start_line et end_line (numéros du fichier, bornes incluses) et replacement (le nouveau texte de ces lignes, sans numéro, avec la même indentation). Ne change que ce qui corrige le problème, sans renommer ni reformater. N\'ajoute jamais de commentaire d\'exception (nosec, nosemgrep, noqa…), ne supprime pas le code fautif sans le remplacer par un équivalent sûr. summary : une ou deux phrases sur la correction. confidence : low, medium ou high.'
    : 'Propose the MINIMAL fix of this finding in the attached file (file.lines, whose first line is number file.first_line). Answer with line replacements: edits[] with start_line and end_line (file line numbers, inclusive) and replacement (the new text of those lines, without line numbers, same indentation). Change only what fixes the problem, without renaming or reformatting. Never add a suppression comment (nosec, nosemgrep, noqa…), and do not delete the faulty code without replacing it with a safe equivalent. summary: one or two sentences on the fix. confidence: low, medium or high.',
  jsonSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['summary', 'confidence', 'edits'],
    properties: {
      summary: text(600),
      confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
      edits: {
        type: 'array', minItems: 1, maxItems: MAX_EDITS,
        items: {
          type: 'object', additionalProperties: false, required: ['start_line', 'end_line', 'replacement'],
          properties: {
            start_line: { type: 'integer', minimum: 1 },
            end_line: { type: 'integer', minimum: 1 },
            replacement: { type: 'string', maxLength: MAX_REPLACEMENT },
          },
        },
      },
    },
  },
  output: ProposeFixOutput,
  // Le code n'est jamais échappé (il deviendrait faux) : il est contrôlé par accept,
  // affiché comme texte dans la console et publié en bloc de code dans la PR.
  finalize: out => ({ ...out, summary: sanitizeText(out.summary, 600), edits: out.edits.map(e => ({ ...e, replacement: e.replacement.replace(/\r\n?/g, '\n') })) }),
  accept: (out, input) => editsAcceptable(out, input),
}
