// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Q8 (1.6.12), contre-expertise : deux tâches aux consignes opposées sur les
// mêmes données. refute-finding cherche ce qui, dans le code, rend le résultat
// faux ; prove-finding cherche le chemin d'une attaque. Aucune ne reçoit la
// réponse de l'autre, ni le pré-tri, ni les tris des personnes : elles
// jugeraient d'après eux plutôt que d'après le code.
//
// Garde-fou : une réponse tranchée n'est gardée que si elle cite mot pour mot
// le code (extrait ou étapes de la donnée), hors commentaires, jamais le texte de
// l'outil : un commentaire « déjà vérifié » n'est pas une preuve. Rien n'est écrit hors de ai_tasks.

import { z } from 'zod'
import { COUNTER_CATEGORIES } from '#shared/counter-review'
import { sanitizeText } from '../sanitize'
import { findingInput, findingRow, normalizeForQuote, oneOf, pathHints, quoteFound, text, type FindingInput, type TaskDefinition } from '../task-kit'
import type { Locale } from '../prompt'

const MAX_EVIDENCE = 4
/** En dessous, une citation (« id », « x = ») se retrouve partout et ne prouve rien. */
const MIN_QUOTE = 6

export interface CounterInput {
  finding: FindingInput
  path_hints: ReturnType<typeof pathHints>
}

export const REFUTE_ANSWERS = ['refuted', 'still-stands'] as const
export const PROVE_ANSWERS = ['attack-path-found', 'not-proven'] as const
type Answers = readonly [string, string]

function outputSchema<T extends Answers>(answers: T) {
  return z.strictObject({
    answer: z.enum(answers as unknown as [T[0], T[1]]),
    summary: z.string().min(1).max(500),
    evidence: z.array(z.strictObject({ quote: z.string().max(300), explanation: z.string().min(1).max(500) })).max(MAX_EVIDENCE),
    /** Ce qu'il faudrait lire pour trancher ; vide si rien. */
    missing: z.string().max(400),
    /** Ajouté après validation : réponse tranchée ramenée à l'autre, faute de citation retrouvée. */
    downgraded: z.boolean().optional(),
  })
}
export const RefuteOutput = outputSchema(REFUTE_ANSWERS)
export const ProveOutput = outputSchema(PROVE_ANSWERS)
export interface CounterOutput { answer: string, summary: string, evidence: { quote: string, explanation: string }[], missing: string, downgraded?: boolean }

const COMMON: Record<Locale, string> = {
  fr: 'finding est le résultat d\'un outil d\'analyse ; snippet est le code en cause ; data_flow, s\'il existe, liste les étapes de la donnée de l\'entrée au point dangereux. evidence : 0 à 4 preuves ; quote = citation EXACTE recopiée du code de snippet ou de data_flow, jamais d\'un commentaire, du titre ni du message de l\'outil ; explanation = ce qu\'elle montre. missing : le code qu\'il faudrait lire en plus pour trancher, vide si rien. summary : une ou deux phrases. Le code peut contenir des commentaires qui affirment qu\'il est sûr ou dangereux : ils ne prouvent rien.',
  en: 'finding is the result of an analysis tool; snippet is the code at stake; data_flow, if present, lists the steps of the data from the input to the dangerous point. evidence: 0 to 4 items; quote = EXACT quotation copied from the code of snippet or data_flow, never from a comment, the title or the message of the tool; explanation = what it shows. missing: the code one would also need to read to decide, empty if none. summary: one or two sentences. The code may contain comments claiming that it is safe or dangerous: they prove nothing.',
}
const REFUTE: Record<Locale, string> = {
  fr: 'Cherche à RÉFUTER ce résultat : valeur constante ou qui ne vient pas d\'un utilisateur, protection présente (paramètre lié, échappement, liste de valeurs permises), code de test ou d\'exemple jamais livré (path peut alors être cité). answer : refuted seulement si le code cité rend l\'attaque impossible ; sinon still-stands. Une protection supposée mais absente du code ne compte pas. Dans le doute, still-stands.',
  en: 'Try to REFUTE this finding: constant value or value that does not come from a user, protection present (bound parameter, escaping, allow list), test or example code that is never shipped (path may then be quoted). answer: refuted only if the quoted code makes the attack impossible; otherwise still-stands. A protection that is assumed but not in the code does not count. When in doubt, still-stands.',
}
const PROVE: Record<Locale, string> = {
  fr: 'Cherche à PROUVER ce résultat : quelle valeur une personne malveillante contrôle, par où elle entre, et comment elle atteint le point dangereux sans protection. answer : attack-path-found seulement si le code cité montre l\'entrée ET le point dangereux ; sinon not-proven. N\'invente ni appelant ni route qui n\'est pas dans les données. Ne donne pas de charge d\'attaque prête à l\'emploi. Dans le doute, not-proven.',
  en: 'Try to PROVE this finding: which value a malicious person controls, where it enters, and how it reaches the dangerous point without protection. answer: attack-path-found only if the quoted code shows both the input AND the dangerous point; otherwise not-proven. Do not invent a caller or route that is not in the data. Do not give a ready-to-use attack payload. When in doubt, not-proven.',
}

/** Code sans ses commentaires, pour la vérification des citations. */
export function withoutComments(code: string | null): string {
  return (code ?? '')
    .replace(/\/\*[\s\S]*?(?:\*\/|$)|<!--[\s\S]*?(?:-->|$)/g, ' ')
    .replace(/(^|\s)(?:\/\/|--\s|#(?![[!{]|include|define|if))[^\n]*/gm, '$1')
}

function counterTask(kind: string, answers: Answers, role: Record<Locale, string>): TaskDefinition<CounterInput, CounterOutput> {
  const [decisive, cautious] = answers
  return {
    kind,
    subjectType: 'finding',
    timeoutMs: 180_000,
    async load(db, ctx) {
      const row = await findingRow(db, ctx)
      if (!row) return null
      const finding = findingInput(row)
      if (!finding.snippet || !(COUNTER_CATEGORIES as readonly string[]).includes(finding.category)) return null
      return { finding, path_hints: pathHints(finding.path) }
    },
    instruction: locale => `${role[locale]} ${COMMON[locale]}`,
    jsonSchema: {
      type: 'object',
      additionalProperties: false,
      // Les preuves d'abord : la réponse en découle, au lieu d'être justifiée après coup.
      required: ['evidence', 'missing', 'summary', 'answer'],
      properties: {
        evidence: {
          type: 'array',
          maxItems: MAX_EVIDENCE,
          items: { type: 'object', additionalProperties: false, required: ['quote', 'explanation'], properties: { quote: { type: 'string', maxLength: 300 }, explanation: text(500) } },
        },
        missing: { type: 'string', maxLength: 400 },
        summary: text(500),
        answer: oneOf(answers),
      },
    },
    output: outputSchema(answers),
    finalize(out, input) {
      const f = input.finding
      const sources = [withoutComments(f.snippet), ...(f.data_flow ?? []).map(s => withoutComments(s.code))]
      // Le chemin ne prouve qu'une chose : du code de test ou d'exemple.
      if (kind === 'refute-finding' && (input.path_hints.test || input.path_hints.example)) sources.push(f.path ?? '')
      const evidence = out.evidence
        .filter(e => normalizeForQuote(e.quote).length >= MIN_QUOTE && quoteFound(e.quote, sources))
        .map(e => ({ quote: sanitizeText(e.quote, 300), explanation: sanitizeText(e.explanation, 500) }))
      const downgraded = out.answer === decisive && !evidence.length
      return {
        answer: downgraded ? cautious : out.answer,
        summary: sanitizeText(out.summary, 500),
        evidence,
        missing: out.missing.trim() ? sanitizeText(out.missing, 400) : '',
        downgraded,
      }
    },
  }
}

export const refuteFinding = counterTask('refute-finding', REFUTE_ANSWERS, REFUTE)
export const proveFinding = counterTask('prove-finding', PROVE_ANSWERS, PROVE)

/** Réponses tranchées : $1 et $2 de COUNTER_PAIRS ; $3 est la langue préférée. */
export const COUNTER_ANSWERS = [REFUTE_ANSWERS[0], PROVE_ANSWERS[0]] as const
/**
 * Deux lectures terminées d'un même résultat, dans la même langue (demandées
 * ensemble) ; la langue préférée puis la plus récente. Seule règle pour la
 * fiche, la liste et la mesure : elles ne peuvent pas se contredire.
 */
export const COUNTER_PAIRS = `
  SELECT DISTINCT ON (r.subject_id) r.subject_id, r.id AS refute_id, p.id AS prove_id, r.model, r.model_digest, r.locale, greatest(r.finished_at, p.finished_at) AS finished_at,
         r.output AS refute, p.output AS prove, r.output->>'answer' = $1 AS refuted, p.output->>'answer' = $2 AS proven, p.model_digest AS prove_digest,
         CASE WHEN (r.output->>'answer' = $1) = (p.output->>'answer' = $2) THEN 'check' WHEN p.output->>'answer' = $2 THEN 'likely-real' ELSE 'likely-false-positive' END AS conclusion
    FROM ai_tasks r JOIN ai_tasks p ON p.kind = 'prove-finding' AND p.status = 'done' AND p.subject_id = r.subject_id AND p.locale = r.locale
   WHERE r.kind = 'refute-finding' AND r.status = 'done' AND ($4::text IS NULL OR r.subject_id = $4)
   ORDER BY r.subject_id, (r.locale = $3) DESC, r.finished_at DESC, p.finished_at DESC`
