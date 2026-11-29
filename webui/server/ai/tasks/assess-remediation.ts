// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I13 (0.9, chantier C), évaluation d'une PR de remédiation
// (assess-remediation) : pour chaque PR de montée de version ouverte par
// Renovate (H8), résumé du changement et risques de rupture déduits :
// - des montées de version du fichier de verrouillage (rapport de Renovate) ;
// - des avis de vulnérabilité connus hors ligne (résultats du projet) ;
// - des emplacements où le projet utilise le paquet (index statique de V2 et
//   I11, sans exécution), joints par la console.
// Publié en commentaire de la PR, marqué « proposé par IA » avec le modèle et
// son empreinte, par le client de forge (contrat 45) et sanitizeForForge.
// L'IA ne décide rien : elle ne fusionne ni ne ferme la PR.
//
// Sujet « remediation » (identifiant = remediations.id), cloisonné au projet.

import { z } from 'zod'
import { redactText } from '../redact'
import { sanitizeDeep } from '../sanitize'
import { oneOf, text, UUID_RE, type TaskDefinition } from '../task-kit'

const MAX_UPGRADES = 20
const MAX_ADVISORIES = 15
const MAX_USAGES = 30

export const AssessContext = z.strictObject({
  upgrades: z.array(z.strictObject({
    name: z.string().min(1).max(214),
    from: z.string().max(64).nullable(),
    to: z.string().max(64).nullable(),
    package_file: z.string().max(1024).nullable(),
  })).max(MAX_UPGRADES),
  usages: z.array(z.strictObject({
    path: z.string().max(512),
    line: z.number().int().min(0).nullable(),
    symbol: z.string().max(200),
  })).max(MAX_USAGES),
  usage_known: z.boolean(),
})
export type AssessContext = z.infer<typeof AssessContext>

export function boundAssessContext(context: unknown): AssessContext | null {
  const p = AssessContext.safeParse(context)
  if (!p.success) return null
  const m = (s: string, n: number) => redactText(s).text.slice(0, n)
  return {
    upgrades: p.data.upgrades.map(u => ({ ...u, name: m(u.name, 214), package_file: u.package_file === null ? null : m(u.package_file, 1024) })),
    usages: p.data.usages.map(u => ({ ...u, path: m(u.path, 512), symbol: m(u.symbol, 200) })),
    usage_known: p.data.usage_known,
  }
}

export interface AssessInput {
  package: { ecosystem: string, name: string, from: string | null, to: string | null }
  advisories: { id: string, severity: string, title: string, kev: boolean }[]
  upgrades: AssessContext['upgrades']
  usages: AssessContext['usages']
  usage_known: boolean
}

export const AssessOutput = z.strictObject({
  summary: z.string().min(1).max(800),
  breaking_risk: z.enum(['low', 'medium', 'high', 'unknown']),
  risks: z.array(z.string().min(1).max(400)).max(6),
  checks: z.array(z.string().min(1).max(300)).max(6),
})
export type AssessOutput = z.infer<typeof AssessOutput>

const str = (v: unknown, n: number) => (typeof v === 'string' ? v.slice(0, n) : null)

export const assessRemediation: TaskDefinition<AssessInput, AssessOutput> = {
  kind: 'assess-remediation',
  subjectType: 'remediation',
  timeoutMs: 180_000,
  async load(db, ctx) {
    if (!ctx.projectId || !UUID_RE.test(ctx.subjectId)) return null
    const c = boundAssessContext(ctx.context)
    if (!c) return null
    const r = await db.query<{ package: Record<string, unknown> | null }>(
      `SELECT package FROM remediations WHERE id = $1 AND project_id = $2 AND source = 'renovate'`, [ctx.subjectId, ctx.projectId])
    const pkg = r.rows[0]?.package
    const name = str(pkg?.name, 214)
    const ecosystem = str(pkg?.ecosystem, 40)
    if (!name || !ecosystem) return null
    // Avis connus hors ligne : résultats SCA de ce projet sur ce paquet (métadonnées seulement).
    const adv = await db.query<{ vuln_ids: string[], severity: string, title: string, kev: boolean }>(
      `SELECT f.vuln_ids, f.severity, f.title,
              EXISTS (SELECT 1 FROM vuln_intel vi WHERE vi.vuln_id = ANY(f.vuln_ids) AND vi.kev) AS kev
         FROM findings f
        WHERE f.project_id = $1 AND f.category = 'sca' AND f.package->>'name' = $2
          AND f.status NOT IN ('fixed', 'false-positive')
        ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], f.severity) LIMIT ${MAX_ADVISORIES}`,
      [ctx.projectId, name])
    return {
      package: { ecosystem, name, from: str(pkg?.from, 64), to: str(pkg?.to, 64) },
      advisories: adv.rows.map(a => ({ id: (a.vuln_ids ?? [])[0]?.slice(0, 64) ?? '-', severity: a.severity, title: redactText(a.title.slice(0, 300)).text, kev: a.kev === true })),
      upgrades: c.upgrades,
      usages: c.usages,
      usage_known: c.usage_known,
    }
  },
  instruction: locale => locale === 'fr'
    ? 'Évalue cette PR de montée de version, sans rien inventer. summary : ce qui change (paquet, versions, avis corrigés). breaking_risk : low, medium, high ou unknown, d\'après l\'écart de versions (majeure, mineure, correctif), les autres montées du fichier de verrouillage et les emplacements où le projet utilise le paquet (usages ; si usage_known vaut false, dis que l\'usage est inconnu). risks : les risques de rupture précis, avec les fichiers concernés. checks : ce qu\'il faut vérifier avant de fusionner. N\'affirme jamais que la PR peut être fusionnée sans revue.'
    : 'Assess this version-upgrade pull request, without inventing anything. summary: what changes (package, versions, fixed advisories). breaking_risk: low, medium, high or unknown, based on the version gap (major, minor, patch), the other lock file upgrades and where the project uses the package (usages; if usage_known is false, say the usage is unknown). risks: the precise breaking risks, with the files concerned. checks: what to verify before merging. Never state that the pull request can be merged without review.',
  jsonSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['summary', 'breaking_risk', 'risks', 'checks'],
    properties: {
      summary: text(800),
      breaking_risk: oneOf(['low', 'medium', 'high', 'unknown']),
      risks: { type: 'array', maxItems: 6, items: text(400) },
      checks: { type: 'array', maxItems: 6, items: text(300) },
    },
  },
  output: AssessOutput,
  finalize: out => sanitizeDeep(out, 800),
}
