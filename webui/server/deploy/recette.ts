// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 54 (0.10, chantier E, J14) : recette éphémère et DAST avant
// production.
//
// 1. Politique de recette : un administrateur HUMAIN déclare une fois, sur une
//    cible de déploiement cd-trigger (J11), le modèle d'URL des environnements
//    de recette, le propriétaire et l'attestation d'autorisation
//    (deploy_targets.config.recette, audit). Aucune cible n'existe sans elle,
//    et elle ne s'écrit que par declareRecettePolicy (createTarget et
//    updateTarget la conservent telle quelle, targets.ts).
// 2. Chaîne : sur verdict favorable de la release, la CD de recette est
//    déclenchée (J11) AVANT la signature du rapport ; la CD rapporte l'URL de
//    l'environnement (API, jeton du projet ou OIDC J4) ; createEphemeralTarget
//    crée une cible DAST « ephemeral » (created_via = 'recette', expiration
//    obligatoire) si et seulement si l'URL correspond au modèle ; une fois ses
//    adresses épinglées par le helper (chantier A), l'analyse DAST passive
//    part ; son verdict ferme la recette (deploy.recette.outcome), puis le
//    rapport de release est construit avec sa section « recette » et signé ;
//    la production (J11 à J13) ne part que si la recette est favorable.
//    DAST injoignable, non concluant, cible suspendue ou URL jamais rapportée :
//    recette défavorable, donc bloquante (G13).
// 3. L'appliance ne déploie ni ne détruit rien : la CD crée et détruit la
//    recette ; l'appliance marque la cible « expired » à l'échéance ou quand
//    la CD le lui signale.

import { createHash, randomBytes } from 'node:crypto'
import { isIP } from 'node:net'
import { z } from 'zod'
import type pg from 'pg'
import { withTransaction, type Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { apiError } from '../utils/http'
import { EnqueueScanError } from '../scans/enqueue'
import type { TargetRow } from './targets'

/** Durée de vie par défaut d'une cible de recette, et bornes. */
export const RECETTE_TTL_DEFAULT_MIN = 120
export const RECETTE_TTL_MIN = 15
export const RECETTE_TTL_MAX = 1440
/** Délai maximal de toute la recette après le verdict de release : au-delà, elle est défavorable. */
export const RECETTE_TIMEOUT_MS = 8 * 3600_000
/** Après la fin de la CD de recette, délai laissé pour rapporter l'URL. */
export const RECETTE_URL_GRACE_MS = 30 * 60_000
/** Délai laissé au helper pour épingler les adresses de la cible. */
export const RECETTE_RESOLVE_MS = 10 * 60_000
export const RECETTE_OUTCOME_ACTION = 'deploy.recette.outcome'
export const RECETTE_PROFILE = 'dast'

const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const LOOPBACK_RE = /^(localhost|.+\.localhost|.+\.local)$/i
const PATH_RE = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,199}$/

export interface ParsedPattern {
  scheme: 'https' | 'http'
  /** Premier label générique (« *.recette.exemple.test ») ou nom exact. */
  wildcard: boolean
  /** Nom exact, ou suffixe après « *. ». */
  host: string
  port: string
  /** Préfixe de chemin, sans « / » final (vide pour la racine). */
  path: string
}

/**
 * Modèle d'URL de recette : https (ou http déclaré par l'administrateur, avec
 * avertissement), un nom DNS (jamais une adresse littérale ni un nom de
 * bouclage), « * » permis seulement comme premier label entier suivi d'au
 * moins deux labels fixes, port facultatif, préfixe de chemin facultatif ;
 * ni identifiants, ni requête, ni fragment. null si le modèle est refusé.
 */
export function parsePattern(raw: string): ParsedPattern | null {
  if (typeof raw !== 'string' || raw.length < 10 || raw.length > 300 || /[\s\\]/.test(raw)) return null
  const m = /^(https?):\/\/([^/?#]+)(\/[^?#]*)?$/.exec(raw)
  if (!m) return null
  const scheme = m[1] as 'https' | 'http'
  let authority = m[2]!
  if (authority.includes('@')) return null
  let port = ''
  const pm = /:(\d{1,5})$/.exec(authority)
  if (pm) {
    const n = Number(pm[1])
    if (n < 1 || n > 65535) return null
    // Port par défaut du schéma : comme l'URL rapportée (u.port vide), il ne s'écrit pas.
    port = n === (scheme === 'https' ? 443 : 80) ? '' : String(n)
    authority = authority.slice(0, -pm[0].length)
  }
  const host = authority.toLowerCase()
  if (isIP(host.replace(/^\[|\]$/g, '')) !== 0 || LOOPBACK_RE.test(host)) return null
  const labels = host.split('.')
  const wildcard = labels[0] === '*'
  const fixed = wildcard ? labels.slice(1) : labels
  if (fixed.length < 2 || !fixed.every(l => LABEL_RE.test(l))) return null
  if (fixed.some(l => l.includes('*'))) return null
  const rawPath = m[3] ?? ''
  if (rawPath && (!PATH_RE.test(rawPath) || rawPath.includes('*') || /%2e|%2f|%5c/i.test(rawPath) || rawPath.split('/').some(s => s === '.' || s === '..'))) return null
  let path = rawPath
  while (path.endsWith('/')) path = path.slice(0, -1)
  return { scheme, wildcard, host: fixed.join('.'), port, path }
}

/**
 * URL rapportée par la CD → URL normalisée si elle correspond au modèle, sinon
 * null. Le nom doit correspondre exactement (ou, avec « * », par UN seul label
 * de plus), le schéma et le port à l'identique, le chemin sous le préfixe ;
 * ni identifiants, ni requête, ni fragment, ni chemin encodé douteux : une
 * redirection ou un paramètre « suivant » ne peut pas élargir la cible.
 */
export function matchRecetteUrl(pattern: string, url: string): string | null {
  const p = parsePattern(pattern)
  if (!p || typeof url !== 'string' || url.length > 500 || /[\s\\]/.test(url) || /%2e|%2f|%5c|%00/i.test(url)) return null
  let u: URL
  try {
    u = new URL(url)
  }
  catch {
    return null
  }
  if (u.protocol !== `${p.scheme}:` || u.username || u.password || u.search || u.hash || url.includes('?') || url.includes('#')) return null
  // Le texte rapporté doit déjà être sous forme normale (aucune réécriture silencieuse par le parseur).
  if (!url.toLowerCase().startsWith(`${p.scheme}://${u.host}`)) return null
  const host = u.hostname.toLowerCase()
  if (isIP(host.replace(/^\[|\]$/g, '')) !== 0) return null
  if (p.wildcard) {
    if (!host.endsWith(`.${p.host}`)) return null
    const label = host.slice(0, -(p.host.length + 1))
    if (!LABEL_RE.test(label)) return null
  }
  else if (host !== p.host) {
    return null
  }
  if (u.port !== p.port) return null
  const path = u.pathname
  if (p.path && path !== p.path && !path.startsWith(`${p.path}/`)) return null
  if (path.split('/').some(s => s === '.' || s === '..')) return null
  const out = `${u.protocol}//${u.host}${path === '/' && !p.path ? '/' : path}`
  return /^https?:\/\/[^/@\s]+(\/\S*)?$/.test(out) && out.length <= 512 ? out : null
}

const patternField = z.string().min(10).max(300).refine(s => parsePattern(s) !== null, { message: 'pattern' })

/** Politique enregistrée dans deploy_targets.config.recette (relue à chaque usage). */
export const recettePolicy = z.strictObject({
  url_pattern: patternField,
  owner: z.string().trim().min(1).max(200),
  attestation: z.string().trim().min(10).max(2000),
  ttl_minutes: z.number().int().min(RECETTE_TTL_MIN).max(RECETTE_TTL_MAX).default(RECETTE_TTL_DEFAULT_MIN),
  declared_by: z.number().int().positive(),
  declared_at: z.string().max(40),
  /**
   * 1.1.40 : DAST de recette en mode actif, confirmé une fois par
   * l'administrateur qui déclare la politique (modale de la console). Absent ou
   * faux : passif, comme avant. Nécessaire aux modules qui n'agissent qu'en
   * actif contre la recette (agent navigateur K14, Xalgorix K11).
   */
  active: z.boolean().default(false),
})
export type RecettePolicy = z.infer<typeof recettePolicy>

/** Corps de la déclaration (modale de la console). */
export const recetteDeclareSchema = z.strictObject({
  url_pattern: patternField,
  owner: z.string().trim().min(1).max(200),
  attestation: z.string().trim().min(10).max(2000),
  ttl_minutes: z.number().int().min(RECETTE_TTL_MIN).max(RECETTE_TTL_MAX).default(RECETTE_TTL_DEFAULT_MIN),
  active: z.boolean().optional(),
  /** Case de la modale : exigée quand active est vrai (sondes actives sur chaque recette). */
  confirm_active: z.literal(true).optional(),
}).refine(v => !v.active || v.confirm_active === true, { message: 'confirm-active', path: ['confirm_active'] })

/** Rapport de la CD : URL de l'environnement créé, ou fin de la recette. */
export const recetteReportSchema = z.union([
  z.strictObject({ scan_id: z.string().uuid(), url: z.string().min(10).max(500) }),
  z.strictObject({ scan_id: z.string().uuid(), state: z.literal('destroyed') }),
])

/** Politique valide d'une configuration cd-trigger, ou null. */
export function policyOf(config: unknown): RecettePolicy | null {
  const raw = (config as { recette?: unknown } | null)?.recette
  if (raw === undefined || raw === null) return null
  const r = recettePolicy.safeParse(raw)
  return r.success ? r.data : null
}

/** Vrai si la configuration porte une politique de recette (même invalide : elle bloque alors la production). */
export function hasRecette(config: unknown): boolean {
  const raw = (config as { recette?: unknown } | null)?.recette
  return raw !== undefined && raw !== null
}

/** Empreinte de l'attestation, reprise dans le rapport signé (le texte reste dans la console). */
export const attestationSha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex')

async function requireHumanAdmin(db: Queryable, userId: number | null | undefined): Promise<void> {
  if (!userId) throw apiError(403, 'E_NOT_HUMAN')
  const u = await db.query<{ kind: string, role: string, is_active: boolean }>('SELECT kind, role, is_active FROM users WHERE id = $1', [userId])
  const row = u.rows[0]
  if (!row || row.kind !== 'human' || !row.is_active) throw apiError(403, 'E_NOT_HUMAN')
  if (row.role !== 'admin') throw apiError(403, 'E_FORBIDDEN')
}

/**
 * Déclare (ou remplace) la politique de recette d'une cible cd-trigger de
 * release. Réservé à un administrateur humain actif ; la route refuse en plus
 * tout jeton d'API. Tracé dans l'audit avec le modèle et l'empreinte de
 * l'attestation.
 */
export async function declareRecettePolicy(db: Queryable, target: TargetRow, input: z.infer<typeof recetteDeclareSchema>, actor: AuditActor): Promise<RecettePolicy> {
  await requireHumanAdmin(db, actor.userId)
  if (target.kind !== 'cd-trigger' || target.on_trigger !== 'release') throw apiError(400, 'E_RECETTE_POLICY', { reason: 'cd-trigger-release-only' })
  const policy: RecettePolicy = {
    url_pattern: input.url_pattern,
    owner: input.owner,
    attestation: input.attestation,
    ttl_minutes: input.ttl_minutes,
    active: input.active === true,
    declared_by: Number(actor.userId),
    declared_at: new Date().toISOString(),
  }
  const config = { ...target.config, recette: policy }
  await db.query('UPDATE deploy_targets SET config = $2 WHERE id = $1', [target.id, JSON.stringify(config)])
  await writeAudit(db, {
    actor, action: 'deploy.recette.declare', outcome: 'success', targetType: 'deploy_target', targetId: target.id,
    details: { project_id: target.project_id, environment: target.environment, url_pattern: policy.url_pattern, owner: policy.owner, ttl_minutes: policy.ttl_minutes, active: policy.active, attestation_sha256: attestationSha256(policy.attestation), insecure: policy.url_pattern.startsWith('http:') },
  })
  return policy
}

/** Retire la politique : la cible redevient une CD ordinaire (administrateur humain). */
export async function removeRecettePolicy(db: Queryable, target: TargetRow, actor: AuditActor): Promise<void> {
  await requireHumanAdmin(db, actor.userId)
  const { recette: _r, ...rest } = target.config as Record<string, unknown>
  await db.query('UPDATE deploy_targets SET config = $2 WHERE id = $1', [target.id, JSON.stringify(rest)])
  await writeAudit(db, { actor, action: 'deploy.recette.remove', outcome: 'success', targetType: 'deploy_target', targetId: target.id, details: { project_id: target.project_id, environment: target.environment } })
}

// --- Cible éphémère ------------------------------------------------------------------------

/** Création d'une cible DAST (chantier A, contrat 49) : injectée pour garder ce module indépendant. */
export interface EphemeralTargetInput {
  name: string
  url: string
  owner: string
  attestation: string
  kind: 'ephemeral'
  expiresAt: Date
  projectId: string
  deploymentId: string
  createdVia: 'recette'
  attestedBy: number
  /** Politique en DAST actif : la cible naît en mode actif, confirmé par l'attestant. */
  active?: boolean
}

export interface DastScanInput {
  projectId: string
  ref: string
  commit: string
  targetId: string
  mode: 'passive' | 'active'
}

export interface RecetteDeps {
  /** createDastTarget du chantier A : insère, chiffre, audite et dépose resolve-dast-target. */
  createTarget: (db: Queryable, input: EphemeralTargetInput, actor: AuditActor) => Promise<{ target: { id: string } }>
  /** Analyse DAST du profil « dast » sur la cible (enqueueScan avec dast, contrat 49) ; lève EnqueueScanError. */
  enqueueDast: (input: DastScanInput) => Promise<{ scanId: string }>
}

let deps: RecetteDeps | null = null

/** Branchement des fonctions du chantier A (plugin de démarrage, tests). */
export function setRecetteDeps(d: RecetteDeps | null): void {
  deps = d
}

export function recetteDeps(): RecetteDeps {
  if (!deps) throw apiError(503, 'E_RECETTE_STATE', { reason: 'dast-unavailable' })
  return deps
}

interface RecetteRun {
  deployment_id: string
  deployment_status: string
  target_id: string
  config: unknown
  project_id: string
  scan_id: string
  scan_verdict: string | null
  suspended: boolean
}

async function loadRecetteRun(db: Queryable, projectId: string, scanId: string): Promise<RecetteRun | null> {
  const r = await db.query<RecetteRun>(
    `SELECT d.id::text AS deployment_id, d.status AS deployment_status, t.id::text AS target_id, t.config, t.project_id::text,
            s.id::text AS scan_id, s.verdict AS scan_verdict, (p.suspended_at IS NOT NULL OR p.archived_at IS NOT NULL) AS suspended
       FROM deployments d JOIN deploy_targets t ON t.id = d.target_id JOIN scans s ON s.id = d.scan_id JOIN projects p ON p.id = t.project_id
      WHERE d.scan_id = $1 AND t.project_id = $2 AND t.kind = 'cd-trigger' AND t.config ? 'recette' AND d.status <> 'refused'
      ORDER BY t.environment LIMIT 1`, [scanId, projectId])
  return r.rows[0] ?? null
}

export interface EphemeralResult { target_id: string, url: string, created: boolean, expires_at: string }

/**
 * Contrat 54 : la CD rapporte l'URL de la recette de l'analyse scanId. La
 * cible n'est créée que si l'URL correspond au modèle déclaré par un
 * administrateur ; elle porte son attestation (attested_by = cet
 * administrateur, encore actif). Idempotent pour la même URL.
 */
export async function createEphemeralTarget(db: Queryable, deploymentId: string, input: { url: string }, actor: AuditActor): Promise<EphemeralResult> {
  const r = await db.query<RecetteRun & { environment: string }>(
    `SELECT d.id::text AS deployment_id, d.status AS deployment_status, t.id::text AS target_id, t.config, t.project_id::text, t.environment,
            s.id::text AS scan_id, s.verdict AS scan_verdict, (p.suspended_at IS NOT NULL OR p.archived_at IS NOT NULL) AS suspended
       FROM deployments d JOIN deploy_targets t ON t.id = d.target_id JOIN scans s ON s.id = d.scan_id JOIN projects p ON p.id = t.project_id
      WHERE d.id = $1`, [deploymentId])
  const run = r.rows[0]
  if (!run) throw apiError(404, 'E_NOT_FOUND')
  const policy = policyOf(run.config)
  if (!policy) throw apiError(409, 'E_RECETTE_POLICY', { reason: 'no-policy' })
  if (run.scan_verdict !== 'passed' || run.suspended || !['running', 'succeeded'].includes(run.deployment_status)) {
    throw apiError(409, 'E_RECETTE_STATE', { reason: run.scan_verdict !== 'passed' ? 'verdict-not-passed' : run.suspended ? 'project-suspended' : 'deployment-not-running' })
  }
  const url = matchRecetteUrl(policy.url_pattern, input.url)
  if (!url) {
    await writeAudit(db, { actor, action: 'deploy.recette.url', outcome: 'failure', targetType: 'deployment', targetId: deploymentId, details: { project_id: run.project_id, scan_id: run.scan_id, reason: 'pattern' } })
    throw apiError(422, 'E_RECETTE_URL')
  }
  // Deux rapports concurrents de la même CD ne créent qu'une cible : vérification et création sous verrou.
  const isPool = (q: Queryable): q is pg.Pool => typeof (q as pg.Pool).connect === 'function' && 'totalCount' in q
  return isPool(db)
    ? withTransaction(db, async (c) => {
        await c.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`recette:${deploymentId}`])
        return createLocked(c, deploymentId, run, policy, url, actor)
      })
    : createLocked(db, deploymentId, run, policy, url, actor)
}

async function createLocked(db: Queryable, deploymentId: string, run: RecetteRun, policy: RecettePolicy, url: string, actor: AuditActor): Promise<EphemeralResult> {
  const existing = await db.query<{ id: string, url: string, state: string, expires_at: string }>(
    `SELECT id::text, url, state, to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at
       FROM dast_targets WHERE deployment_id = $1 AND created_via = 'recette' ORDER BY created_at LIMIT 1`, [deploymentId])
  if (existing.rows[0]) {
    const e = existing.rows[0]
    if (e.url === url && e.state === 'active') return { target_id: e.id, url, created: false, expires_at: e.expires_at }
    throw apiError(409, 'E_RECETTE_STATE', { reason: 'already-reported' })
  }
  // L'attestation est celle de l'administrateur qui a déclaré la politique : il doit l'être encore.
  const admin = await db.query<{ ok: boolean }>(`SELECT (kind = 'human' AND role = 'admin' AND is_active) AS ok FROM users WHERE id = $1`, [policy.declared_by])
  if (!admin.rows[0]?.ok) throw apiError(409, 'E_RECETTE_POLICY', { reason: 'declarer-not-admin' })
  const expiresAt = new Date(Date.now() + policy.ttl_minutes * 60_000)
  const name = `recette-${deploymentId.slice(0, 8)}-${randomBytes(3).toString('hex')}`
  const created = await recetteDeps().createTarget(db, {
    name, url, owner: policy.owner, attestation: policy.attestation, kind: 'ephemeral', expiresAt,
    projectId: run.project_id, deploymentId, createdVia: 'recette', attestedBy: policy.declared_by,
    ...(policy.active ? { active: true } : {}),
  }, actor)
  await writeAudit(db, {
    actor, action: 'deploy.recette.target', outcome: 'success', targetType: 'deployment', targetId: deploymentId,
    details: { project_id: run.project_id, scan_id: run.scan_id, dast_target_id: created.target.id, url, expires_at: expiresAt.toISOString(), mode: policy.active ? 'active' : 'passive' },
  })
  return { target_id: created.target.id, url, created: true, expires_at: expiresAt.toISOString() }
}

/** Fin de la recette signalée par la CD (environnement détruit) : la cible expire. */
export async function releaseRecette(db: Queryable, deploymentId: string, actor: AuditActor): Promise<number> {
  const r = await db.query(
    `UPDATE dast_targets SET state = 'expired'
      WHERE deployment_id = $1 AND created_via = 'recette' AND state = 'active'`, [deploymentId])
  const n = r.rowCount ?? 0
  if (n) await writeAudit(db, { actor, action: 'deploy.recette.destroyed', outcome: 'success', targetType: 'deployment', targetId: deploymentId, details: { targets: n } })
  return n
}

/** Échéance : toute cible éphémère dépassée passe « expired » (passe périodique). */
export async function expireEphemeralTargets(db: Queryable): Promise<number> {
  const r = await db.query(`UPDATE dast_targets SET state = 'expired' WHERE kind = 'ephemeral' AND state = 'active' AND expires_at <= now()`)
  return r.rowCount ?? 0
}

/** Exécution de recette de l'analyse, pour la route de la CD. */
export async function recetteRunFor(db: Queryable, projectId: string, scanId: string): Promise<RecetteRun | null> {
  return loadRecetteRun(db, projectId, scanId)
}

// --- Issue de la recette -------------------------------------------------------------------

export type RecetteReason
  = | 'cd-failed' | 'cd-refused' | 'url-missing' | 'target-unresolved' | 'target-suspended' | 'target-expired' | 'target-removed'
    | 'dast-unavailable' | 'dast-failed' | 'dast-inconclusive' | 'dast-error' | 'timeout' | 'policy-invalid'

export interface RecetteOutcome {
  state: 'none' | 'pending' | 'passed' | 'failed'
  reason: RecetteReason | null
  deployment_id: string | null
  target_id: string | null
  dast_scan_id: string | null
}

interface OutcomeRow {
  deployment_id: string
  status: string
  error: string | null
  config: unknown
  run_created_at: Date
  run_finished_at: Date | null
  scan_finished_at: Date | null
  dast_finished_at: Date | null
  project_id: string
  commit_sha: string
  ref: string
  target_id: string | null
  target_state: string | null
  target_active: boolean | null
  target_created_at: Date | null
  addresses: number | null
  dast_scan_id: string | null
  dast_status: string | null
  dast_verdict: string | null
}

const SYSTEM: AuditActor = { type: 'system', username: 'system' }

async function recordOutcome(db: Queryable, scanId: string, o: RecetteOutcome): Promise<void> {
  const done = await db.query('SELECT 1 FROM audit_log WHERE action = $1 AND target_type = \'scan\' AND target_id = $2 LIMIT 1', [RECETTE_OUTCOME_ACTION, scanId])
  if (done.rowCount) return
  await writeAudit(db, {
    actor: SYSTEM, action: RECETTE_OUTCOME_ACTION, outcome: o.state === 'passed' ? 'success' : 'failure', targetType: 'scan', targetId: scanId,
    details: { state: o.state, reason: o.reason, deployment_id: o.deployment_id, dast_target_id: o.target_id, dast_scan_id: o.dast_scan_id },
  })
}

/** Issue déjà enregistrée (une seule fois par analyse), ou null. */
export async function recordedOutcome(db: Queryable, scanId: string): Promise<RecetteOutcome | null> {
  const r = await db.query<{ details: Record<string, unknown> }>(
    `SELECT details FROM audit_log WHERE action = $1 AND target_type = 'scan' AND target_id = $2 ORDER BY id LIMIT 1`, [RECETTE_OUTCOME_ACTION, scanId])
  const d = r.rows[0]?.details
  if (!d) return null
  const str = (v: unknown) => (typeof v === 'string' ? v : null)
  return { state: d.state === 'passed' ? 'passed' : 'failed', reason: str(d.reason) as RecetteReason | null, deployment_id: str(d.deployment_id), target_id: str(d.dast_target_id), dast_scan_id: str(d.dast_scan_id) }
}

/**
 * Avance la recette d'une analyse de release d'un pas et rend son issue :
 * « none » sans exécution de recette, « pending » tant que la CD, l'URL,
 * l'épinglage ou l'analyse DAST sont attendus, puis « passed » ou « failed »
 * (enregistrée une fois). Dépose l'analyse DAST quand la cible est prête.
 * La CD elle-même est avancée par steps.ts (advanceCd). Ne lève que sur une
 * erreur de base de données.
 */
export async function advanceRecette(db: Queryable, scanId: string, now = Date.now()): Promise<RecetteOutcome> {
  const recorded = await recordedOutcome(db, scanId)
  if (recorded) return recorded
  const r = await db.query<OutcomeRow>(
    `SELECT d.id::text AS deployment_id, d.status, d.error, t.config, d.created_at AS run_created_at, d.finished_at AS run_finished_at,
            s.finished_at AS scan_finished_at, s.project_id::text, s.commit_sha, s.ref,
            dt.id::text AS target_id, dt.state AS target_state,
            (dt.mode = 'active' AND dt.active_confirmed_by IS NOT NULL AND dt.active_confirmed_at IS NOT NULL) AS target_active, dt.created_at AS target_created_at, cardinality(dt.addresses) AS addresses,
            ds.id::text AS dast_scan_id, ds.status AS dast_status, ds.verdict AS dast_verdict, ds.finished_at AS dast_finished_at
       FROM deployments d JOIN deploy_targets t ON t.id = d.target_id JOIN scans s ON s.id = d.scan_id
       LEFT JOIN LATERAL (SELECT * FROM dast_targets x WHERE x.deployment_id = d.id AND x.created_via = 'recette' ORDER BY x.created_at LIMIT 1) dt ON true
       LEFT JOIN LATERAL (SELECT * FROM scans y WHERE y.dast_target_id = dt.id AND y.trigger = 'dast' ORDER BY y.queued_at DESC LIMIT 1) ds ON true
      WHERE d.scan_id = $1 AND t.kind = 'cd-trigger' AND t.config ? 'recette'
      ORDER BY t.environment LIMIT 1`, [scanId])
  const x = r.rows[0]
  if (!x) return { state: 'none', reason: null, deployment_id: null, target_id: null, dast_scan_id: null }
  const base = { deployment_id: x.deployment_id, target_id: x.target_id, dast_scan_id: x.dast_scan_id }
  const fail = async (reason: RecetteReason): Promise<RecetteOutcome> => {
    const o: RecetteOutcome = { state: 'failed', reason, ...base }
    await recordOutcome(db, scanId, o)
    return o
  }
  const started = (x.scan_finished_at ?? x.run_created_at).getTime()
  const timedOut = now - started > RECETTE_TIMEOUT_MS
  if (!policyOf(x.config)) return fail('policy-invalid')
  // CD de recette refusée (cible désactivée, projet suspendu) : la porte ne disparaît pas, elle est fermée.
  if (x.status === 'refused') return fail('cd-refused')
  // Analyse DAST terminée : son verdict décide, quoi qu'il soit advenu de la CD depuis,
  // pourvu qu'elle se soit terminée dans le délai de la recette.
  if (x.dast_scan_id && ['done', 'error', 'cancelled'].includes(x.dast_status ?? '')) {
    if (x.dast_finished_at && x.dast_finished_at.getTime() - started > RECETTE_TIMEOUT_MS) return fail('timeout')
    if (x.dast_status === 'done' && x.dast_verdict === 'passed') {
      const o: RecetteOutcome = { state: 'passed', reason: null, ...base }
      await recordOutcome(db, scanId, o)
      return o
    }
    return fail(x.dast_status !== 'done' ? 'dast-error' : x.dast_verdict === 'failed' ? 'dast-failed' : 'dast-inconclusive')
  }
  if (timedOut) return fail('timeout')
  if (x.status === 'failed') return fail('cd-failed')
  if (!x.target_id) {
    if (x.status === 'succeeded' && x.run_finished_at && now - x.run_finished_at.getTime() > RECETTE_URL_GRACE_MS) return fail('url-missing')
    return { state: 'pending', reason: null, ...base }
  }
  if (x.target_state !== 'active') return fail(`target-${x.target_state}` as RecetteReason)
  if (x.dast_scan_id) return { state: 'pending', reason: null, ...base }
  if (!x.addresses) {
    if (x.target_created_at && now - x.target_created_at.getTime() > RECETTE_RESOLVE_MS) return fail('target-unresolved')
    return { state: 'pending', reason: null, ...base }
  }
  // Cible prête : analyse DAST passive (contrat 49 : le mode effectif reste passif sans demande explicite),
  // active seulement si la cible est née en mode actif confirmé (politique « DAST actif », 1.1.40).
  if (!deps) return fail('dast-unavailable')
  const mode = x.target_active === true ? 'active' : 'passive'
  try {
    const q = await deps.enqueueDast({ projectId: x.project_id, ref: x.ref, commit: x.commit_sha, targetId: x.target_id, mode })
    await writeAudit(db, { actor: SYSTEM, action: 'deploy.recette.dast', outcome: 'success', targetType: 'deployment', targetId: x.deployment_id, details: { scan_id: scanId, dast_scan_id: q.scanId, dast_target_id: x.target_id, mode } })
    return { state: 'pending', reason: null, ...base, dast_scan_id: q.scanId }
  }
  catch (err) {
    if (err instanceof EnqueueScanError) {
      await writeAudit(db, { actor: SYSTEM, action: 'deploy.recette.dast', outcome: 'failure', targetType: 'deployment', targetId: x.deployment_id, details: { scan_id: scanId, error: err.code } })
      return fail('dast-unavailable')
    }
    throw err
  }
}

/** Vrai si une exécution de déploiement est l'étape de recette (cd-trigger portant une politique). */
export function isRecetteRun(run: { kind: string, config: unknown }): boolean {
  return run.kind === 'cd-trigger' && hasRecette(run.config)
}
