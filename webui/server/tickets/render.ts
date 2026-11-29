// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H9, I26 (0.9, chantier B) : contenu d'un ticket et de ses commentaires, en
// Markdown restreint, rendu ensuite par le client du gestionnaire
// (sanitizeForForge pour une forge, jiraFromMarkdown pour Jira). Rien n'est
// publié sans passer par l'un d'eux.
// - Faits du résultat : gravité, outil, règle, emplacement, composant,
//   références (liens fiables construits ici, jamais repris de l'IA),
//   responsables CODEOWNERS (F6), lien vers la console ;
// - jamais la valeur d'un secret (F7) : pour un secret, ni message ni extrait,
//   seulement son type ; tout texte libre d'un outil est masqué (redact) puis
//   échappé ; l'extrait de code n'est jamais repris ;
// - texte rédigé par l'IA (I26) : marqué « proposé par IA », avec le modèle
//   et son empreinte ; sinon gabarit standard ;
// - repère Scanoria (empreinte du résultat) : retrouve un ticket déjà créé
//   (base restaurée, création interrompue) au lieu d'en ouvrir un second.

import { escapeInline, stripControls } from '../forges/sanitize'
import { referenceLinks } from '../ai/sanitize'
import { redact } from '../findings/redact'
import { ticketTitle } from './client'

export type TicketLocale = 'fr' | 'en'

/** Résultat tel que lu pour un ticket (findings, colonnes choisies). */
export interface TicketFinding {
  id: string
  project_id: string
  fingerprint: string
  tool: string
  rule_id: string
  category: string
  severity: string
  title: string
  message: string | null
  path: string | null
  start_line: number | null
  cwe: string[]
  vuln_ids: string[]
  package: { ecosystem?: string | null, name?: string | null, version?: string | null, fixed?: string[] | null } | null
  secret_type: string | null
  malicious: boolean
  owners: string[]
}

/** Texte rédigé par l'IA (tâche draft-ticket), déjà validé et échappé par la tâche. */
export interface AiDraft {
  title: string
  context: string
  risk: string
  fix: string
  model: string
  digest: string
}

export interface TicketDraft {
  title: string
  body: string
  aiDrafted: boolean
}

const T = {
  fr: {
    severity: 'Gravité', tool: 'Outil', rule: 'Règle', location: 'Emplacement', component: 'Composant', fixedIn: 'corrigé en',
    references: 'Références', owners: 'Responsables', secret: 'Secret', secretNote: 'La valeur du secret n\'est jamais transmise : seulement son type.',
    malicious: 'Paquet malveillant (avis MAL-) : bloquant, sans exception possible.',
    context: 'Contexte', risk: 'Risque', fix: 'Correction recommandée', open: 'Voir le résultat dans Scanoria',
    ai: (model: string, digest: string) => `Proposé par IA (modèle ${model}, empreinte ${digest}) : à relire.`,
    std: 'Ticket créé automatiquement par Scanoria quand le résultat a été confirmé. Il n\'est jamais fermé par l\'appliance.',
    marker: 'Référence Scanoria',
    riskBy: {
      secrets: 'Un secret présent dans le dépôt peut être réutilisé par toute personne qui lit le code ou son historique.',
      sca: 'Une dépendance vulnérable expose l\'application aux attaques connues contre ce composant.',
      container: 'Un composant vulnérable de l\'image expose les conteneurs qui en sont issus.',
      iac: 'Une configuration d\'infrastructure fautive peut ouvrir un accès ou affaiblir la protection des données.',
      sast: 'Le code présente un motif connu de vulnérabilité.',
      default: 'Le résultat a été confirmé par une personne de l\'équipe.',
    } as Record<string, string>,
    fixBy: {
      secrets: 'Révoquer le secret, puis le retirer du dépôt et de son historique ; le remplacer par une variable fournie à l\'exécution.',
      upgrade: (v: string) => `Monter le composant à la version ${v} ou plus récente.`,
      default: 'Corriger le code ou la configuration à l\'emplacement indiqué ; l\'explication détaillée est dans la console.',
    },
    similar: (fid: string) => `Un résultat semblable a été rattaché à ce ticket (${fid}).`,
    fixed: (fid: string, n: number) => `Le résultat ${fid} n'apparaît plus dans l'analyse n° ${n} : il est corrigé. Le ticket reste ouvert, sa fermeture est une décision de l'équipe.`,
    still: (n: number, ids: string[]) => `Le ticket a été fermé, mais l'analyse de vérification n° ${n} trouve toujours ${ids.length > 1 ? 'les résultats' : 'le résultat'} ${ids.join(', ')}.`,
    verifyFailed: (n: number) => `Le ticket a été fermé, mais l'analyse de vérification n° ${n} n'a pas abouti : la correction sera vérifiée par la prochaine analyse.`,
  },
  en: {
    severity: 'Severity', tool: 'Tool', rule: 'Rule', location: 'Location', component: 'Component', fixedIn: 'fixed in',
    references: 'References', owners: 'Owners', secret: 'Secret', secretNote: 'The secret value is never sent: only its type.',
    malicious: 'Malicious package (MAL- advisory): blocking, no exception possible.',
    context: 'Context', risk: 'Risk', fix: 'Recommended fix', open: 'Open the finding in Scanoria',
    ai: (model: string, digest: string) => `Proposed by AI (model ${model}, digest ${digest}): please review.`,
    std: 'Ticket created automatically by Scanoria when the finding was confirmed. The appliance never closes it.',
    marker: 'Scanoria reference',
    riskBy: {
      secrets: 'A secret in the repository can be reused by anyone who reads the code or its history.',
      sca: 'A vulnerable dependency exposes the application to the known attacks against this component.',
      container: 'A vulnerable component of the image exposes the containers built from it.',
      iac: 'A faulty infrastructure configuration can open access or weaken data protection.',
      sast: 'The code matches a known vulnerability pattern.',
      default: 'The finding was confirmed by a team member.',
    } as Record<string, string>,
    fixBy: {
      secrets: 'Revoke the secret, then remove it from the repository and its history; replace it with a variable provided at run time.',
      upgrade: (v: string) => `Upgrade the component to version ${v} or later.`,
      default: 'Fix the code or configuration at the given location; the detailed explanation is in the console.',
    },
    similar: (fid: string) => `A similar finding was attached to this ticket (${fid}).`,
    fixed: (fid: string, n: number) => `Finding ${fid} no longer appears in scan #${n}: it is fixed. The ticket stays open: closing it is the team's decision.`,
    still: (n: number, ids: string[]) => `The ticket was closed, but verification scan #${n} still finds ${ids.length > 1 ? 'findings' : 'finding'} ${ids.join(', ')}.`,
    verifyFailed: (n: number) => `The ticket was closed, but verification scan #${n} did not complete: the fix will be checked by the next scan.`,
  },
} as const

/** Repère de recherche d'un résultat : un mot alphanumérique tiré de son empreinte G19. */
export function findingMarker(fingerprint: string): string {
  return `scnf${fingerprint.toLowerCase().replace(/[^0-9a-f]/g, '').slice(0, 32)}`
}

/** Identifiant court d'un résultat, affiché dans les commentaires. */
export function shortFinding(id: string): string {
  return id.slice(0, 8)
}

/** Lien vers le résultat dans la console (null : adresse de la console inconnue). */
export function findingLink(consoleUrl: string | null, f: Pick<TicketFinding, 'id' | 'project_id'>): string | null {
  return consoleUrl ? `${consoleUrl}/findings?finding=${f.id}&project_id=${f.project_id}&status=all` : null
}

const isSecret = (f: TicketFinding) => f.category === 'secrets' || !!f.secret_type

/** Texte libre d'un outil : masqué (aucun secret), une ligne, échappé, borné. */
function toolText(s: string | null | undefined, max = 300): string {
  return escapeInline(redact(s ?? '', { aggressive: true }), max)
}

/**
 * Texte d'un span de code (règle, emplacement) : une ligne, sans « ` »,
 * borné, sans mention possible. Aucun échappement Markdown, qui resterait
 * visible dans le span ;
 * sanitizeForForge (forge) ou le balisage Jira neutralisent le reste.
 */
function codeText(s: string | null | undefined, max: number): string {
  // Gluon (U+2060) après « @ # ! ~ » : ni mention ni référence, même hors span.
  let t = stripControls(redact(s ?? '', { aggressive: true })).replace(/`/g, '\'').replace(/\s+/g, ' ').trim().replace(/([@#!~])/g, '$1\u2060')
  if (t.length > max) t = `${t.slice(0, max - 1)}…`
  return t || '-'
}

/** Titre du ticket : rédigé par l'IA, ou gravité et titre du résultat. */
export function standardTitle(f: TicketFinding): string {
  const where = f.path ? ` (${f.path.split('/').slice(-2).join('/')})` : ''
  return ticketTitle(`[${f.severity}] ${redact(f.title, { aggressive: true })}${where}`)
}

function factLines(f: TicketFinding, locale: TicketLocale, consoleUrl: string | null): string[] {
  const t = T[locale]
  const lines: string[] = []
  lines.push(`- **${t.severity} :** ${escapeInline(f.severity, 20)} · **${t.tool} :** ${escapeInline(f.tool, 100)} · **${t.rule} :** \`${codeText(f.rule_id, 200)}\``)
  if (f.path) lines.push(`- **${t.location} :** \`${codeText(f.path, 300)}${f.start_line ? `:${f.start_line}` : ''}\``)
  if (f.package?.name) {
    const fixed = (f.package.fixed ?? []).filter(v => typeof v === 'string').slice(0, 3)
    lines.push(`- **${t.component} :** ${escapeInline([f.package.ecosystem, f.package.name, f.package.version].filter(Boolean).join(' '), 200)}${fixed.length ? ` (${t.fixedIn} ${escapeInline(fixed.join(', '), 100)})` : ''}`)
  }
  if (isSecret(f)) lines.push(`- **${t.secret} :** ${escapeInline(f.secret_type ?? 'generic', 100)}. ${t.secretNote}`)
  if (f.malicious) lines.push(`- ${t.malicious}`)
  const refs = referenceLinks(f.cwe ?? [], f.vuln_ids ?? [])
  if (refs.length) lines.push(`- **${t.references} :** ${refs.map(r => `[${escapeInline(r.label, 60)}](${r.url})`).join(', ')}`)
  const owners = (f.owners ?? []).slice(0, 10).map(o => escapeInline(o.replace(/^@/, ''), 100))
  if (owners.length) lines.push(`- **${t.owners} :** ${owners.join(', ')}`)
  const link = findingLink(consoleUrl, f)
  if (link) lines.push('', `[${t.open}](${link})`)
  return lines
}

/** Explication I2 déjà faite pour le résultat (même projet), reprise par le gabarit standard. */
export interface Explanation {
  risk: string
  fix: string
}

function standardSections(f: TicketFinding, locale: TicketLocale, explanation: Explanation | null): { context: string, risk: string, fix: string } {
  const t = T[locale]
  const context = isSecret(f) ? toolText(f.title, 300) : toolText(f.message || f.title, 600)
  const risk = explanation?.risk ? escapeInline(explanation.risk, 1500) : (t.riskBy[f.category] ?? t.riskBy.default!)
  const fixed = (f.package?.fixed ?? []).find(v => typeof v === 'string')
  const fix = isSecret(f) ? t.fixBy.secrets : explanation?.fix ? escapeInline(explanation.fix, 2000) : fixed ? t.fixBy.upgrade(escapeInline(fixed, 60)) : t.fixBy.default
  return { context, risk, fix }
}

/**
 * Ticket d'un résultat. `ai` : rédaction I26 (projet sans « aucun envoi à
 * l'IA », connecteur actif) ; `explanation` : explication I2 existante, hors
 * IA seulement quand le projet l'autorise (l'appelant en décide).
 */
export function renderTicket(f: TicketFinding, opts: { locale: TicketLocale, consoleUrl: string | null, ai?: AiDraft | null, explanation?: Explanation | null }): TicketDraft {
  const t = T[opts.locale]
  const ai = opts.ai ?? null
  const s = ai
    ? { context: escapeInline(ai.context, 1500), risk: escapeInline(ai.risk, 1500), fix: escapeInline(ai.fix, 2000) }
    : standardSections(f, opts.locale, opts.explanation ?? null)
  const body = [
    ...factLines(f, opts.locale, opts.consoleUrl),
    '',
    `### ${t.context}`, '', s.context,
    '',
    `### ${t.risk}`, '', s.risk,
    '',
    `### ${t.fix}`, '', s.fix,
    '',
    ai ? `_${escapeInline(t.ai(ai.model, ai.digest.slice(0, 19)), 300)}_` : `_${t.std}_`,
    '',
    `${t.marker} : ${findingMarker(f.fingerprint)}`,
  ]
  return {
    title: ai ? ticketTitle(`[${f.severity}] ${ai.title}`) : standardTitle(f),
    body: body.join('\n'),
    aiDrafted: !!ai,
  }
}

/** Commentaires posés par l'appliance (jamais une fermeture). */
export const ticketComments = {
  similar: (locale: TicketLocale, f: TicketFinding, consoleUrl: string | null) => {
    const link = findingLink(consoleUrl, f)
    return [T[locale].similar(shortFinding(f.id)), '', ...factLines(f, locale, null), ...(link ? ['', `[${T[locale].open}](${link})`] : []), '', `${T[locale].marker} : ${findingMarker(f.fingerprint)}`].join('\n')
  },
  fixed: (locale: TicketLocale, findingId: string, scanNumber: number) => T[locale].fixed(shortFinding(findingId), scanNumber),
  stillPresent: (locale: TicketLocale, scanNumber: number, findingIds: string[]) => T[locale].still(scanNumber, findingIds.map(shortFinding)),
  verifyFailed: (locale: TicketLocale, scanNumber: number) => T[locale].verifyFailed(scanNumber),
}
