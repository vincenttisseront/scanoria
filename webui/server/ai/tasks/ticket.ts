// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I26, tickets rédigés (draft-ticket, sujet « ticket ») : titre et
// description clairs (contexte, risque, correction recommandée) du ticket
// qu'ouvrira l'appliance pour un résultat confirmé (H9). L'identifiant du
// sujet est celui du résultat : le ticket n'existe pas encore.
// - Entrée : le résultat MASQUÉ du projet de la tâche (findingInput : pour un
//   secret, ni message ni extrait, seulement son type), et l'explication I2
//   du même résultat quand elle existe ; rien d'un autre projet.
// - Sortie revalidée puis échappée ; le ticket porte « proposé par IA », le
//   modèle et son empreinte (tickets/render.ts). Une sortie hors schéma est
//   rejetée : le ticket est alors rédigé par le gabarit standard.
// - Aucune écriture hors des tables ai_* : c'est la synchronisation des
//   tickets (server/tickets/) qui crée le ticket.

import { z } from 'zod'
import { sanitizeText } from '../sanitize'
import { findingInput, findingRow, text, type FindingInput, type TaskDefinition } from '../task-kit'

export interface DraftTicketInput {
  finding: FindingInput
  /** I2 : explication déjà faite du même résultat (risque et correction seulement). */
  explanation: { risk: string, fix: string } | null
}

/** Champs repris de l'explication I2 (explain-finding), relus sans dépendre du registre des tâches. */
const Explanation = z.object({ risk: z.string().min(1).max(1500), fix: z.string().min(1).max(2000) })

export const DraftTicketOutput = z.strictObject({
  title: z.string().min(1).max(120),
  context: z.string().min(1).max(1500),
  risk: z.string().min(1).max(1500),
  fix: z.string().min(1).max(2000),
})
export type DraftTicketOutput = z.infer<typeof DraftTicketOutput>

export const draftTicket: TaskDefinition<DraftTicketInput, DraftTicketOutput> = {
  kind: 'draft-ticket',
  subjectType: 'ticket',
  timeoutMs: 120_000,
  async load(db, ctx) {
    const f = await findingRow(db, ctx)
    if (!f) return null
    const r = await db.query<{ output: unknown }>(
      `SELECT output FROM ai_tasks WHERE kind = 'explain-finding' AND subject_type = 'finding' AND subject_id = $1 AND project_id = $2
          AND status = 'done' ORDER BY finished_at DESC NULLS LAST LIMIT 1`, [ctx.subjectId, ctx.projectId])
    const parsed = Explanation.safeParse(r.rows[0]?.output)
    return {
      finding: findingInput(f),
      explanation: parsed.success ? { risk: sanitizeText(parsed.data.risk, 1500), fix: sanitizeText(parsed.data.fix, 2000) } : null,
    }
  },
  instruction: locale => locale === 'fr'
    ? 'Rédige le ticket qu\'une équipe de développement recevra pour ce résultat d\'analyse confirmé : title (titre court et précis, sans gravité ni préfixe, au plus 100 caractères), context (où et quoi, en 2 à 4 phrases, d\'après les données seulement), risk (pourquoi c\'est un risque ici et ce qui peut arriver), fix (correction recommandée, concrète, en étapes courtes si besoin). Reprends l\'explication fournie quand elle existe. N\'écris jamais de valeur de secret, de mention de personne (@…) ni de lien. Tu rédiges seulement : tu ne décides rien.'
    : 'Write the ticket a development team will receive for this confirmed analysis finding: title (short and precise, no severity or prefix, at most 100 characters), context (where and what, in 2 to 4 sentences, based on the data only), risk (why it is a risk here and what can happen), fix (concrete recommended fix, in short steps if needed). Reuse the explanation provided when there is one. Never write a secret value, a mention of a person (@…) or a link. You only write: you decide nothing.',
  jsonSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['title', 'context', 'risk', 'fix'],
    properties: { title: text(120), context: text(1500), risk: text(1500), fix: text(2000) },
  },
  output: DraftTicketOutput,
  finalize: out => ({
    title: sanitizeText(out.title, 120),
    context: sanitizeText(out.context, 1500),
    risk: sanitizeText(out.risk, 1500),
    fix: sanitizeText(out.fix, 2000),
  }),
}
