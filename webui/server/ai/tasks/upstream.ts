// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// W10 (1.3.5, docs/VEILLE.md), lecture des notes d'une release amont
// (upstream-release) : une release d'une dépendance directe, déjà retenue par
// une détection par mots-clés sans IA (shared/upstream.ts), est lue par l'IA,
// qui dit si elle corrige probablement une faille (security-fix,
// not-security, unclear), en une ou deux phrases. Marquée IA, jamais une
// décision : rien n'entre dans le verdict ni ne change un statut.
//
// Sujet « upstream », sans projet : clé « github.com/<o>/<n>@<tag> ». Seul le
// texte public de la release part (décision D6), masqué comme le reste, et
// seulement si un projet qui accepte l'IA a ce dépôt en dépendance (rien
// d'un projet « aucun envoi à l'IA »). Les identifiants d'avis de la sortie
// sont limités à ceux que les notes citent : l'IA n'en invente aucun.

import { z } from 'zod'
import { redactText } from '../redact'
import { sanitizeText } from '../sanitize'
import { oneOf, text, type TaskDefinition } from '../task-kit'
import { parseUpstreamSubject, UPSTREAM_SUBJECT_RE } from '#shared/upstream'

export const UPSTREAM_VERDICTS = ['security-fix', 'not-security', 'unclear'] as const

export interface UpstreamInput {
  repo: string
  tag: string
  title: string
  published_at: string
  keywords: string[]
  advisory_ids: string[]
  notes: string
}

const ADVISORY_ID = /^(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$/i

export const UpstreamOutput = z.strictObject({
  verdict: z.enum(UPSTREAM_VERDICTS),
  summary: z.string().min(1).max(600),
  advisory_ids: z.array(z.string().regex(ADVISORY_ID)).max(10),
})
export type UpstreamOutput = z.infer<typeof UpstreamOutput>

export const readUpstreamRelease: TaskDefinition<UpstreamInput, UpstreamOutput> = {
  kind: 'upstream-release',
  subjectType: 'upstream',
  projectScoped: false,
  subjectPattern: UPSTREAM_SUBJECT_RE,
  timeoutMs: 90_000,
  async load(db, ctx) {
    const k = parseUpstreamSubject(ctx.subjectId)
    if (!k) return null
    const { rows } = await db.query<{ title: string, published_at: Date, keywords: string[], advisory_ids: string[], excerpt: string }>(
      `SELECT r.title, r.published_at, r.keywords, r.advisory_ids, r.excerpt FROM upstream_releases r
        WHERE r.repo = $1 AND r.tag = $2
          AND EXISTS (SELECT 1 FROM package_signals ps JOIN sbom_components c ON c.purl = ps.purl JOIN projects p ON p.id = c.project_id
                       WHERE ps.repo = r.repo AND NOT p.ai_opt_out AND p.archived_at IS NULL)`, [k.repo, k.tag])
    const r = rows[0]
    if (!r) return null
    return {
      repo: k.repo, tag: k.tag, title: redactText(r.title).text, published_at: r.published_at.toISOString().slice(0, 10),
      keywords: r.keywords, advisory_ids: r.advisory_ids, notes: redactText(r.excerpt).text,
    }
  },
  instruction: locale => locale === 'fr'
    ? 'Ces notes de version publiques d\'une dépendance ont été retenues par une recherche de mots-clés (keywords). Dis si la release corrige probablement une faille de sécurité : verdict (security-fix si les notes décrivent la correction d\'une faille, not-security si les mots-clés sont fortuits, comme une politique de sécurité ou une dépendance de développement mise à jour sans faille, unclear si les notes ne permettent pas de le dire), summary (une ou deux phrases factuelles sur ce qui est corrigé et ce qu\'il faut faire), advisory_ids (identifiants CVE ou GHSA cités dans les notes, aucun autre).'
    : 'These public release notes of a dependency were selected by a keyword search (keywords). Say whether the release probably fixes a security flaw: verdict (security-fix if the notes describe fixing a flaw, not-security if the keywords are incidental, such as a security policy or a development dependency updated without a flaw, unclear if the notes do not allow to tell), summary (one or two factual sentences on what is fixed and what to do), advisory_ids (CVE or GHSA identifiers cited in the notes, no other).',
  jsonSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['verdict', 'summary', 'advisory_ids'],
    properties: {
      verdict: oneOf(UPSTREAM_VERDICTS),
      summary: text(600),
      advisory_ids: { type: 'array', maxItems: 10, items: { type: 'string', maxLength: 30 } },
    },
  },
  output: UpstreamOutput,
  finalize: (out, input) => {
    const cited = new Set(input.advisory_ids.map(i => i.toUpperCase()))
    return {
      verdict: out.verdict,
      summary: sanitizeText(out.summary, 600),
      advisory_ids: [...new Set(out.advisory_ids.map(i => i.toUpperCase()))].filter(i => cited.has(i)),
    }
  },
}
