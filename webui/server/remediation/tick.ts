// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Passe de remédiation (0.9, chantier C), appelée par la console
// (server/utils/runtime.ts), environ chaque minute. Tout est automatique
// (principe 8), rien n'est fusionné :
// 1. I4 : correctif demandé une fois par résultat critical/high éligible ;
//    tâche propose-fix terminée → diff construit puis vérifié (contrat 46) ;
//    correctif vérifié → PR brouillon « proposé par IA » (contrat 45).
// 2. H8 : Renovate lancé une fois par jour par projet qui a des dépendances
//    vulnérables ; chaque PR ouverte est analysée avec le profil des PR (G9).
// 3. I13 : évaluation IA de chaque PR Renovate, publiée en commentaire.
// 4. État des PR (fusionnée, fermée) relu dans la forge.
// Sans connecteur IA, seules les étapes 2 et 4 ont un effet.

import type pg from 'pg'
import type { Queryable } from '../utils/db'
import { readModulesState } from '../utils/catalog'
import { readPlanCatalog } from '../scans/plan'
import { connectorEnabled, enqueueAiTask, AI_PRIORITY } from '../ai/enqueue'
import { AssessOutput } from '../ai/tasks/assess-remediation'
import { FIX_CATEGORIES } from '../ai/tasks/propose-fix'
import { escapeInline } from '../forges/sanitize'
import { projectForge } from '../forges/context'
import { enqueuePullRequestScan } from '../forges/pr'
import { remediationWriter } from '../forges/remediation'
import { FixError, materializeFix, requestFix } from './fix'
import { OpenPrError, openRemediationPr } from './pr'
import { enqueueRemediation, projectRemediationAccess } from './renovate'

const RENOVATE_BRANCH_PREFIX = 'scanoria/renovate-'

const MAX_FIX_REQUESTS = 3
const MAX_MATERIALIZE = 10
const MAX_OPEN_PRS = 3
const MAX_RENOVATE = 2
const MAX_RENOVATE_CANDIDATES = 25
const MAX_PR_SYNC = 20
const MAX_COMMENTS = 5
const RENOVATE_INTERVAL = '24 hours'
const STALE_AFTER = '24 hours'

type Log = (msg: string) => void

export interface RemediationTickConfig {
  modulesStateFile: string
  catalogIndexFile: string
}

async function step(name: string, log: Log, fn: () => Promise<void>): Promise<void> {
  await fn().catch((e: unknown) => log(`${name}: ${(e as Error).message}`))
}

/** Résultats critical/high éligibles, jamais encore proposés au modèle. */
async function requestFixes(db: Queryable, log: Log): Promise<void> {
  if (!(await connectorEnabled())) return
  const r = await db.query<{ id: string }>(
    `SELECT f.id::text FROM findings f JOIN projects p ON p.id = f.project_id
      WHERE f.severity IN ('critical', 'high') AND f.category = ANY($1::text[]) AND f.secret_type IS NULL
        AND f.status IN ('new', 'confirmed') AND f.origin = 'module' AND f.path IS NOT NULL AND f.start_line IS NOT NULL
        AND p.archived_at IS NULL AND p.suspended_at IS NULL AND NOT p.ai_opt_out AND p.forge_id IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM remediations r WHERE r.finding_id = f.id AND r.source = 'ai-fix')
        AND NOT EXISTS (SELECT 1 FROM ai_tasks t WHERE t.kind = 'propose-fix' AND t.subject_type = 'finding' AND t.subject_id = f.id::text)
      ORDER BY array_position(ARRAY['critical', 'high'], f.severity), f.created_at DESC
      LIMIT $2`, [[...FIX_CATEGORIES], MAX_FIX_REQUESTS])
  for (const f of r.rows) {
    await requestFix(db, { findingId: f.id }).catch((e: unknown) => {
      // Résultat inéligible ou fichier illisible : pas de nouvel essai automatique (une tâche « skipped » le note).
      if (e instanceof FixError && e.code !== 'E_FIX_AI_UNAVAILABLE') {
        return db.query(
          `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, status, error, finished_at)
           SELECT 'propose-fix', project_id, 'finding', id::text, 'skipped', $2, now() FROM findings WHERE id = $1`, [f.id, e.code])
      }
      log(`fix ${f.id}: ${(e as Error).message}`)
    })
  }
}

async function materialize(db: Queryable, log: Log): Promise<void> {
  const r = await db.query<{ id: string }>(
    `SELECT t.id::text FROM ai_tasks t
      JOIN findings f ON f.id::text = t.subject_id AND f.project_id = t.project_id
      WHERE t.kind = 'propose-fix' AND t.status = 'done' AND t.subject_type = 'finding'
        AND f.status NOT IN ('fixed', 'false-positive')
        AND NOT EXISTS (SELECT 1 FROM remediations r WHERE r.ai_task_id = t.id)
        AND t.finished_at >= now() - interval '7 days'
      ORDER BY t.finished_at LIMIT $1`, [MAX_MATERIALIZE])
  for (const t of r.rows) await materializeFix(db, t.id).catch((e: unknown) => log(`fix task ${t.id}: ${(e as Error).message}`))
}

async function openVerified(db: Queryable, log: Log): Promise<void> {
  const r = await db.query<{ id: string }>(
    `SELECT id::text FROM remediations WHERE source = 'ai-fix' AND state = 'verified' AND verified_at IS NOT NULL AND pr_external_id IS NULL
      ORDER BY verified_at LIMIT $1`, [MAX_OPEN_PRS])
  for (const x of r.rows) {
    await openRemediationPr(db, x.id).catch(async (e: unknown) => {
      if (e instanceof OpenPrError && e.code === 'E_REMEDIATION_FORGE') return // forge non configurée ou muette : plus tard
      log(`remediation ${x.id}: ${(e as Error).message}`)
      // Aucune PR en double : un échec d'ouverture arrête la remédiation (visible dans la console).
      await db.query(`UPDATE remediations SET state = 'error', error = $2, updated_at = now() WHERE id = $1 AND state = 'verified'`,
        [x.id, `${(e as { code?: string }).code ?? 'E_REMEDIATION_OPEN'}: ${(e as Error).message}`.slice(0, 1000)])
    })
  }
}

async function runRenovate(db: Queryable, cfg: RemediationTickConfig): Promise<void> {
  const state = await readModulesState(cfg.modulesStateFile)
  if (!state.available || !state.modules.some(m => m.id === 'renovate')) return
  const catalog = await readPlanCatalog(cfg.catalogIndexFile)
  // 1.3.2 (W13) : une alerte de veille sur une dépendance qui a une version corrigée
  // passe devant, sans attendre l'intervalle : une remédiation après chaque alerte ;
  // un projet qui ne peut pas partir (forge, file occupée) laisse passer les suivants.
  const urgent = await db.query<{ id: string }>(
    `SELECT p.id::text FROM projects p
      WHERE p.forge_id IS NOT NULL AND p.archived_at IS NULL AND p.suspended_at IS NULL AND p.source_kind = 'git'
        AND EXISTS (SELECT 1 FROM veille_alerts va JOIN findings f ON f.id = va.finding_id
                     WHERE va.project_id = p.id AND NOT va.baseline AND va.alerted_at > now() - interval '7 days'
                       AND f.package IS NOT NULL AND jsonb_typeof(f.package->'fixed') = 'array' AND jsonb_array_length(f.package->'fixed') > 0
                       AND f.status NOT IN ('fixed', 'false-positive')
                       AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.project_id = p.id AND s.trigger = 'remediation' AND s.queued_at >= va.alerted_at))
      ORDER BY (SELECT max(s.queued_at) FROM scans s WHERE s.project_id = p.id AND s.trigger = 'remediation') ASC NULLS FIRST, p.id
      LIMIT $1`, [MAX_RENOVATE_CANDIDATES])
  let queued = 0
  for (const p of urgent.rows) {
    if (queued >= MAX_RENOVATE) break
    if (await enqueueRemediation(db, { projectId: p.id, installed: state.modules, catalog })) queued++
  }
  // Candidats les moins récemment servis d'abord ; un projet sans rien à proposer
  // (aucune version corrigée, forge absente) n'empêche pas les suivants.
  const r = await db.query<{ id: string }>(
    `SELECT p.id::text FROM projects p
      WHERE p.forge_id IS NOT NULL AND p.archived_at IS NULL AND p.suspended_at IS NULL AND p.source_kind = 'git'
        AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.project_id = p.id AND s.trigger = 'remediation' AND s.queued_at >= now() - interval '${RENOVATE_INTERVAL}')
        AND EXISTS (SELECT 1 FROM findings f WHERE f.project_id = p.id AND f.category = 'sca' AND f.package IS NOT NULL
                     AND jsonb_typeof(f.package->'fixed') = 'array' AND jsonb_array_length(f.package->'fixed') > 0
                     AND f.status NOT IN ('fixed', 'false-positive'))
      ORDER BY (SELECT max(s.queued_at) FROM scans s WHERE s.project_id = p.id AND s.trigger = 'remediation') ASC NULLS FIRST, p.id
      LIMIT $1`, [MAX_RENOVATE_CANDIDATES])
  for (const p of r.rows) {
    if (queued >= MAX_RENOVATE) break
    if (await enqueueRemediation(db, { projectId: p.id, installed: state.modules, catalog })) queued++
  }
}

/** PR ouvertes : analysées avec le profil des PR (Renovate), état relu (toutes). */
async function syncPrs(db: pg.Pool, log: Log): Promise<void> {
  const r = await db.query<{ id: string, project_id: string, source: string, pr_external_id: string, branch: string | null }>(
    `SELECT id::text, project_id::text, source, pr_external_id, branch FROM remediations
      WHERE state = 'open' AND pr_external_id IS NOT NULL ORDER BY updated_at LIMIT $1`, [MAX_PR_SYNC])
  for (const x of r.rows) {
    const number = Number(x.pr_external_id)
    if (!Number.isInteger(number) || number < 1) continue
    await step(`remediation ${x.id}`, log, async () => {
      const acc = await projectRemediationAccess(db, x.project_id)
      if (!acc) return
      const state = await remediationWriter(acc.access, { consoleUrl: null }).pullRequestState(acc.repository, number)
      if (state !== 'open') {
        await db.query(`UPDATE remediations SET state = $2, updated_at = now() WHERE id = $1 AND state = 'open'`, [x.id, state])
        return
      }
      await db.query(`UPDATE remediations SET updated_at = now() WHERE id = $1`, [x.id])
      const ctx = await projectForge(db, x.project_id)
      if (!ctx) return
      const pr = await ctx.publisher.pullRequest(ctx.repo, number)
      // Le numéro vient du conteneur Renovate ou de la forge : la PR doit porter la branche de l'appliance,
      // sinon ce n'est pas la nôtre (jamais commentée ni suivie).
      const ours = x.source === 'renovate' ? pr.head_ref.startsWith(RENOVATE_BRANCH_PREFIX) : pr.head_ref === x.branch
      if (!ours) {
        await db.query(`UPDATE remediations SET state = 'error', error = 'E_REMEDIATION_FORGE: pull request is not on the appliance branch', updated_at = now()
                         WHERE id = $1 AND state = 'open'`, [x.id])
        return
      }
      // Chaque PR de remédiation passe par le profil des PR du projet (G9) ; une seule analyse par commit de tête.
      // Une PR Dependabot n'est pas la nôtre : seulement suivie, analysée comme toute PR par l'interrogation ou le webhook.
      if (x.source !== 'dependabot') await enqueuePullRequestScan(db, ctx, pr)
    })
  }
}

/** Commentaire I13 (Markdown ; neutralisé par le client de forge). */
export function assessmentComment(out: AssessOutput, model: { name: string | null, digest: string | null }, locale: 'fr' | 'en'): string {
  const fr = locale === 'fr'
  const risk = { low: fr ? 'faible' : 'low', medium: fr ? 'moyen' : 'medium', high: fr ? 'élevé' : 'high', unknown: fr ? 'inconnu' : 'unknown' }[out.breaking_risk]
  const lines = [
    fr
      ? '**Évaluation proposée par IA** (Scanoria). Elle aide à la revue et ne remplace pas les contrôles : l\'appliance ne fusionne jamais cette PR.'
      : '**Assessment proposed by AI** (Scanoria). It helps the review and does not replace the checks: the appliance never merges this pull request.',
    '',
    escapeInline(out.summary, 800),
    '',
    `${fr ? 'Risque de rupture' : 'Breaking risk'} : ${risk}`,
  ]
  if (out.risks.length) lines.push('', fr ? 'Risques :' : 'Risks:', ...out.risks.map(r => `- ${escapeInline(r, 400)}`))
  if (out.checks.length) lines.push('', fr ? 'À vérifier :' : 'To check:', ...out.checks.map(c => `- ${escapeInline(c, 300)}`))
  lines.push('', `${fr ? 'Modèle' : 'Model'} : ${escapeInline(model.name ?? '-', 120)} (${escapeInline((model.digest ?? '-').slice(0, 80), 80)})`)
  return lines.join('\n')
}

async function assess(db: Queryable, log: Log): Promise<void> {
  // Demande : PR Renovate ouverte, sans commentaire ni tâche.
  if (await connectorEnabled()) {
    const r = await db.query<{ id: string, project_id: string, package: { upgrades?: unknown } | null }>(
      `SELECT r.id::text, r.project_id::text, r.package FROM remediations r JOIN projects p ON p.id = r.project_id
        WHERE r.source = 'renovate' AND r.state = 'open' AND r.pr_comment_id IS NULL
          AND NOT p.ai_opt_out AND p.archived_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM ai_tasks t WHERE t.kind = 'assess-remediation' AND t.subject_type = 'remediation' AND t.subject_id = r.id::text)
        ORDER BY r.created_at LIMIT $1`, [MAX_COMMENTS])
    for (const x of r.rows) {
      const ups = Array.isArray(x.package?.upgrades) ? x.package!.upgrades as Record<string, unknown>[] : []
      const s = (v: unknown, n: number) => (typeof v === 'string' ? v.slice(0, n) : null)
      await enqueueAiTask(db, {
        kind: 'assess-remediation', subjectType: 'remediation', subjectId: x.id, projectId: x.project_id, priority: AI_PRIORITY.precompute,
        context: {
          upgrades: ups.slice(0, 20).filter(u => typeof u?.name === 'string').map(u => ({ name: s(u.name, 214)!, from: s(u.from, 64), to: s(u.to, 64), package_file: s(u.package_file, 1024) })),
          // Usage statique du paquet : non calculé dans cette version (le modèle le dit « inconnu »).
          usages: [],
          usage_known: false,
        },
      }).catch((e: unknown) => log(`assess ${x.id}: ${(e as Error).message}`))
    }
  }
  // Publication : tâche terminée, commentaire pas encore posé.
  const done = await db.query<{ id: string, project_id: string, pr_external_id: string, output: unknown, model: string | null, model_digest: string | null, locale: 'fr' | 'en' }>(
    `SELECT DISTINCT ON (r.id) r.id::text, r.project_id::text, r.pr_external_id, t.output, t.model, t.model_digest, t.locale
       FROM remediations r JOIN ai_tasks t ON t.kind = 'assess-remediation' AND t.subject_type = 'remediation' AND t.subject_id = r.id::text AND t.status = 'done'
      WHERE r.source = 'renovate' AND r.state = 'open' AND r.pr_comment_id IS NULL AND r.pr_external_id IS NOT NULL
      ORDER BY r.id, t.finished_at DESC LIMIT $1`, [MAX_COMMENTS])
  for (const x of done.rows) {
    const out = AssessOutput.safeParse(x.output)
    if (!out.success) continue
    await step(`assess comment ${x.id}`, log, async () => {
      const ctx = await projectForge(db, x.project_id)
      if (!ctx) return
      const id = await ctx.publisher.upsertComment(ctx.repo, Number(x.pr_external_id), assessmentComment(out.data, { name: x.model, digest: x.model_digest }, x.locale), null)
      await db.query(`UPDATE remediations SET pr_comment_id = $2, updated_at = now() WHERE id = $1 AND pr_comment_id IS NULL`, [x.id, String(id).slice(0, 128)])
    })
  }
}

/** Remédiations restées « proposée » ou « en vérification » (analyse jamais conclue) : en erreur au-delà d'un jour. */
async function expireStale(db: Queryable): Promise<void> {
  await db.query(
    `UPDATE remediations SET state = 'error', error = 'E_REMEDIATION_TIMEOUT: verification not concluded', updated_at = now()
      WHERE source = 'ai-fix' AND state IN ('proposed', 'verifying') AND updated_at < now() - interval '${STALE_AFTER}'`)
}

/** Une passe ; chaque étape est indépendante, une erreur n'arrête pas les suivantes. */
export async function remediationTick(pool: pg.Pool, cfg: RemediationTickConfig, log: Log = m => console.error(`[remediation] ${m}`)): Promise<void> {
  await step('expire', log, () => expireStale(pool))
  await step('fix requests', log, () => requestFixes(pool, log))
  await step('fix materialize', log, () => materialize(pool, log))
  await step('fix PRs', log, () => openVerified(pool, log))
  await step('renovate', log, () => runRenovate(pool, cfg))
  await step('PR sync', log, () => syncPrs(pool, log))
  await step('assess', log, () => assess(pool, log))
}
