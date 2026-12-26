// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// enqueueScan (contrat 4 de la 0.3) : met une analyse en file. Priorité de
// SCAN_PRIORITY selon le déclencheur, numéro croissant par projet, fusion
// d'une demande identique déjà en file (même projet, même commit ou même ref
// sans commit, même profil). Un rejeu (G11) reprend le plan d'origine.

import type pg from 'pg'
import { COMMIT_RE, SCAN_PRIORITY, SLUG_RE, type ScanTrigger } from '#shared/analysis'
import { UUID_V4_RE } from '#shared/schemas'
import { gitRef } from './contract'
import { profileForSlot, slotFor, type ProjectProfiles, type PullRequestRef } from '../profiles/resolve'
import { authorizeDastScan } from '../dast/authorize'
import { projectDastTarget } from '../dast/targets'
import { DAST_PRIORITY, DAST_TRIGGER, type DastMode, type DastRefusal } from '#shared/dast'

export interface EnqueueScanInput {
  projectId: string
  ref: string
  commit?: string | null
  /** 0.10 (A) : « dast », analyse DAST à la demande (server/dast/scans.ts). */
  trigger: ScanTrigger | typeof DAST_TRIGGER
  profileSlug?: string | null
  requestedBy?: number | null
  apiTokenId?: string | null
  replayOf?: string | null
  /**
   * 0.7 (D, contrat 33) : analyse d'une PR, {number, base_sha, base_ref,
   * head_sha, head_ref, author} (et changed_files pour G18).
   */
  pullRequest?: (PullRequestRef & Record<string, unknown>) | null
  /** 0.7 (D, G18) : analyse limitée aux fichiers modifiés (exige pullRequest). */
  incremental?: boolean
  /**
   * 0.10 (A, contrat 49) : cible DAST visée et mode demandé, autorisés par
   * authorizeDastScan dans la même transaction. Sans ce champ, un profil qui
   * couvre la catégorie dast prend la cible active du projet, en mode passif.
   * cves (1.6.17, T10) : contrôle ciblé, seuls les modèles Nuclei de ces CVE.
   */
  dast?: { targetId: string, mode: DastMode, cves?: string[] } | null
  /** 1.1.40 : aucun DAST demandé au lancement (« Aucune cible »), même si le profil le couvre. */
  noDast?: boolean
}

export interface EnqueueScanResult {
  scanId: string
  number: number
  /** true : une demande identique était déjà en file, elle est réutilisée. */
  merged: boolean
}

export type EnqueueErrorCode
  = | 'E_SCAN_PROJECT_NOT_FOUND' | 'E_SCAN_PROJECT_ARCHIVED' | 'E_SCAN_PROFILE' | 'E_SCAN_REF'
    | 'E_SCAN_REPLAY' | 'E_SCAN_SOURCE'
    // 0.10 (A) : cible DAST refusée (raison dans dastReason).
    | 'E_SCAN_DAST'

export class EnqueueScanError extends Error {
  constructor(readonly code: EnqueueErrorCode, readonly dastReason?: DastRefusal) {
    super(dastReason ? `${code}: ${dastReason}` : code)
    this.name = 'EnqueueScanError'
  }
}

type Db = Pick<pg.Pool, 'connect'>

interface ProjectRow {
  id: string
  source_kind: 'git' | 'archive'
  profile_id: string
  gate_id: string
  archived_at: Date | null
  extra: Record<string, unknown>
}

/** Référence d'une archive téléversée : aucune ref Git, une étiquette fixe. */
export const ARCHIVE_REF = 'archive'

/** Déclencheurs qui ne lancent jamais de DAST (essai F13, vérification I4, remédiation H8, re-corrélation). */
const NO_DAST_TRIGGERS = new Set<string>(['trial', 'verify', 'remediation', 'recorrelate', 'local'])

type DastChoice = { targetId: string, mode: DastMode } | null

/**
 * Cible DAST de l'analyse (contrat 49) : celle demandée, refusée si
 * authorizeDastScan la refuse ; sinon la cible active du projet, en passif,
 * quand le profil couvre la catégorie dast (release, dast). Rejeu : la cible
 * d'origine, réautorisée (G11).
 */
async function chooseDast(client: pg.PoolClient, input: EnqueueScanInput, projectId: string, profileId: string, replayed: DastChoice): Promise<DastChoice> {
  const explicit = input.dast ?? replayed
  if (explicit) {
    // 1.1.40 : une cible explicite n'a de sens que pour un profil qui couvre le DAST (déclencheur dast mis à part).
    if (input.dast && input.trigger !== DAST_TRIGGER) {
      const c = await client.query<{ dast: boolean }>(`SELECT ('dast' = ANY (categories)) AS dast FROM profiles WHERE id = $1`, [profileId])
      if (!c.rows[0]?.dast) throw new EnqueueScanError('E_SCAN_DAST', 'target-missing')
    }
    const auth = await authorizeDastScan(client, { targetId: explicit.targetId, mode: explicit.mode, projectId })
    if (!auth.ok) throw new EnqueueScanError('E_SCAN_DAST', auth.reason)
    return { targetId: auth.target.id, mode: auth.mode }
  }
  if (input.noDast || NO_DAST_TRIGGERS.has(input.trigger) || input.trigger === 'replay') return null
  const p = await client.query<{ dast: boolean }>(
    `SELECT ('dast' = ANY (categories)) AS dast FROM profiles WHERE id = $1`, [profileId])
  if (!p.rows[0]?.dast) return null
  const target = await projectDastTarget(client, projectId)
  if (!target) return null
  const auth = await authorizeDastScan(client, { targetId: target.id, mode: 'passive', projectId })
  return auth.ok ? { targetId: auth.target.id, mode: 'passive' } : null
}

export async function enqueueScan(db: Db, input: EnqueueScanInput): Promise<EnqueueScanResult> {
  if (!UUID_V4_RE.test(input.projectId)) throw new EnqueueScanError('E_SCAN_PROJECT_NOT_FOUND')
  if (input.commit != null && !COMMIT_RE.test(input.commit)) throw new EnqueueScanError('E_SCAN_REF')
  if (input.profileSlug != null && !SLUG_RE.test(input.profileSlug)) throw new EnqueueScanError('E_SCAN_PROFILE')
  if (input.replayOf != null && (!UUID_V4_RE.test(input.replayOf) || input.trigger !== 'replay')) throw new EnqueueScanError('E_SCAN_REPLAY')
  if (input.trigger === 'replay' && input.replayOf == null) throw new EnqueueScanError('E_SCAN_REPLAY')
  if (input.dast && (!UUID_V4_RE.test(input.dast.targetId) || NO_DAST_TRIGGERS.has(input.trigger) || input.trigger === 'replay')) {
    throw new EnqueueScanError('E_SCAN_DAST', 'target-missing')
  }

  const client = await db.connect()
  try {
    await client.query('BEGIN')
    // Verrou du projet : numérotation et fusion sans course entre deux appels.
    const p = await client.query<ProjectRow>(
      `SELECT id, source_kind, profile_id, gate_id, archived_at,
              to_jsonb(projects) - 'detection' AS extra
         FROM projects WHERE id = $1 FOR UPDATE`, [input.projectId])
    const project = p.rows[0]
    if (!project) throw new EnqueueScanError('E_SCAN_PROJECT_NOT_FOUND')
    if (project.archived_at) throw new EnqueueScanError('E_SCAN_PROJECT_ARCHIVED')

    let ref = input.ref
    let commit = input.commit ?? null
    let profileId = project.profile_id
    let gateId = project.gate_id
    let plan: unknown = null
    let replayedDast: DastChoice = null
    let cves = input.dast?.cves ?? null
    // Archive : la dernière téléversée du projet (projects.upload_id, migration 004).
    const projectUpload = typeof project.extra.upload_id === 'string' ? project.extra.upload_id : null
    let uploadId: string | null = project.source_kind === 'archive' ? projectUpload : null

    if (input.trigger === 'replay') {
      const o = await client.query<{ commit_sha: string | null, ref: string, profile_id: string, gate_id: string, plan: unknown, upload_id: string | null, dast_target_id: string | null, dast_mode: DastMode | null, dast_cves: string[] | null }>(
        `SELECT commit_sha, ref, profile_id, gate_id, plan, upload_id, dast_target_id::text, dast_mode, dast_cves FROM scans
          WHERE id = $1 AND project_id = $2 AND trigger NOT IN ('trial', 'verify', 'remediation', 'local')`,
        [input.replayOf, project.id])
      const orig = o.rows[0]
      // Une analyse d'essai (F13) ne se rejoue jamais : sa candidate n'est pas une version de production.
      if (!orig || !orig.plan) throw new EnqueueScanError('E_SCAN_REPLAY')
      ref = orig.ref
      commit = orig.commit_sha
      profileId = orig.profile_id
      gateId = orig.gate_id
      plan = orig.plan
      uploadId = orig.upload_id
      cves = orig.dast_cves
      if (orig.dast_target_id) replayedDast = { targetId: orig.dast_target_id, mode: orig.dast_mode ?? 'passive' }
    }
    else {
      if (project.source_kind === 'archive') {
        ref = ARCHIVE_REF
        if (!uploadId) throw new EnqueueScanError('E_SCAN_SOURCE')
      }
      else if (!gitRef.safeParse(ref).success) {
        throw new EnqueueScanError('E_SCAN_REF')
      }
      if (input.profileSlug) {
        const pr = await client.query<{ id: string }>('SELECT id FROM profiles WHERE slug = $1 AND archived_at IS NULL', [input.profileSlug])
        if (!pr.rows[0]) throw new EnqueueScanError('E_SCAN_PROFILE')
        profileId = pr.rows[0].id
      }
      else {
        // 0.7 (G9, contrat 29) : profil du déclencheur (PR, nuit, release), sinon profile_id.
        profileId = profileForSlot(project.extra as unknown as ProjectProfiles, slotFor(input.trigger, input.pullRequest))
      }
    }

    const dast = await chooseDast(client, input, project.id, profileId, replayedDast)
    const priority = input.trigger === DAST_TRIGGER ? DAST_PRIORITY : SCAN_PRIORITY[input.trigger]
    // Une analyse DAST n'est jamais fusionnée : sa cible et son mode lui sont propres.
    if (input.trigger !== 'replay' && input.trigger !== DAST_TRIGGER && !input.dast) {
      const dup = await client.query<{ id: string, number: number }>(
        `SELECT id, number FROM scans
          WHERE project_id = $1 AND status = 'queued' AND profile_id = $2 AND gate_id = $6 AND trigger NOT IN ('replay', 'trial', 'verify', 'remediation', 'local')
            AND ($3::text IS NULL AND commit_sha IS NULL AND ref = $4 OR commit_sha = $3)
            AND upload_id IS NOT DISTINCT FROM $5
            AND ($7::bigint IS NULL OR pull_request IS NULL OR (pull_request ->> 'number')::bigint = $7)
            AND trigger <> 'dast' AND dast_target_id IS NOT DISTINCT FROM $8::uuid AND dast_mode IS NOT DISTINCT FROM $9::text
          ORDER BY queued_at LIMIT 1`,
        [project.id, profileId, commit, ref, uploadId, gateId, typeof input.pullRequest?.number === 'number' ? input.pullRequest.number : null,
          dast?.targetId ?? null, dast?.mode ?? null])
      if (dup.rows[0]) {
        // La demande la plus urgente l'emporte ; l'ancienneté est conservée.
        await client.query('UPDATE scans SET priority = GREATEST(priority, $2) WHERE id = $1', [dup.rows[0].id, priority])
        // 0.7 (D) : un push puis l'ouverture de la PR sur le même commit → une seule analyse, celle de la PR.
        if (input.pullRequest) {
          await client.query(
            'UPDATE scans SET pull_request = $2, incremental = $3 WHERE id = $1 AND pull_request IS NULL',
            [dup.rows[0].id, JSON.stringify(input.pullRequest), input.incremental === true])
        }
        await client.query('COMMIT')
        return { scanId: dup.rows[0].id, number: dup.rows[0].number, merged: true }
      }
    }

    // 1.6.17 (T10) : un seul contrôle ciblé à la fois par application, même demandé deux fois au même instant.
    if (dast && cves?.length) {
      const busy = await client.query(`SELECT 1 FROM scans WHERE dast_target_id = $1 AND dast_cves IS NOT NULL AND status IN ('queued', 'dispatched', 'running', 'ingesting')`, [dast.targetId])
      if (busy.rowCount) throw new EnqueueScanError('E_SCAN_DAST', 'already-running')
    }

    const ins = await client.query<{ id: string, number: number }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, upload_id, profile_id, gate_id,
                          plan, replay_of, requested_by, api_token_id, pull_request, incremental, dast_target_id, dast_mode, dast_cves)
       VALUES ($1, (SELECT COALESCE(max(number), 0) + 1 FROM scans WHERE project_id = $1),
               $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
       RETURNING id, number`,
      [project.id, input.trigger, priority, ref, commit, uploadId, profileId, gateId,
        plan === null ? null : JSON.stringify(plan), input.replayOf ?? null, input.requestedBy ?? null, input.apiTokenId ?? null,
        input.pullRequest ? JSON.stringify(input.pullRequest) : null, !!input.pullRequest && input.incremental === true,
        dast?.targetId ?? null, dast?.mode ?? null, dast && cves?.length ? cves : null])
    // 1.6.17 (T10) : failles prises par ce contrôle, dans la même transaction.
    if (dast && cves?.length) {
      await client.query(
        'UPDATE dast_cve_checks SET scan_id = $3, requested_at = now(), hold = NULL WHERE target_id = $1 AND cve = ANY($2::text[])',
        [dast.targetId, cves, ins.rows[0]!.id])
    }
    await client.query('COMMIT')
    return { scanId: ins.rows[0]!.id, number: ins.rows[0]!.number, merged: false }
  }
  catch (err) {
    await client.query('ROLLBACK').catch(() => {})
    throw err
  }
  finally {
    client.release()
  }
}
