// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Points d'appel du worker vers les autres chantiers de la 0.3, par leur
// contrat seulement (chantiers-0.3/README.md) :
// - A : decryptSecret (contrat 2), runProjectSchedules ;
// - D : ingestModuleOutputs, finalizeScanFindings (contrat 5) ;
// - E : evaluateGate (contrat 6) ;
// - F : enqueueAiTask (contrat 7).
// A, D, E et F sont branchés (F : version d'attente de ai/enqueue.ts, remplacée par F).
// Tant qu'un chantier n'est pas fusionné, son entrée est un bouchon sans
// effet ; le bouchon du verdict rend « non concluant » (G13 : jamais un
// verdict favorable par défaut). À la fusion, chaque bouchon est remplacé par
// l'import réel, sans autre changement.

import type pg from 'pg'
import type { Queryable } from '../utils/db'
import type { AiSubjectType, VerdictDetails } from '#shared/analysis'
import { GateRules } from '#shared/analysis'
import { enqueueAiTask } from '../ai/enqueue'
import { enqueueAfterVerdict } from '../ai/hooks'
import { recordCriticality } from '../critical/record'
import { recordFindingScopes } from '../findings/scope'
import { recordSecretValidity } from '../findings/secret-validity'
import { recordVulnerableCalls } from '../findings/vulnerable-call'
import { recordProofs } from '../findings/proofs'
import { recordWatchCoverage } from '../veille/coverage'
import { recordForgeAlertCoverage } from '../forges/alerts'
import { finalizeScanFindings, ingestModuleOutputs } from '../findings/ingest'
import { evaluateGate } from '../gates/evaluate'
import type { enqueueScan } from './enqueue'
import { decryptSecret } from '../utils/secrets'
import { runProjectSchedules } from '../projects/schedule'
import { ingestSbomFile } from '../sbom/ingest'
import { applyGateFloor, planGateFloor } from '../profiles/locks'
import { applyPullRequestBaseline } from '../gates/pr-baseline'
import { publishScan } from '../forges/publish'

export interface IngestOutcome { count: number, newCount: number, errors: unknown[] }

/** Contrat 7 (webui/server/ai/enqueue.ts). */
export interface AiTaskRequest {
  kind: string
  subjectType: AiSubjectType
  subjectId: string
  projectId: string | null
  locale?: 'fr' | 'en'
  priority?: number
  requestedBy?: number | null
  /** Contexte joint (ai_tasks.context, 0.4) : extrait masqué et borné d'un journal pour I15. */
  context?: Record<string, unknown>
}

export interface Integrations {
  decryptSecret: (db: Queryable, credentialId: string) => Promise<{ kind: string, value: string, username: string | null | undefined }>
  ingestModuleOutputs: (db: pg.Pool, args: { scanId: string, moduleId: string, resultDir: string, outputs: Record<string, string>, aiRelay?: boolean }) => Promise<IngestOutcome>
  finalizeScanFindings: (db: pg.Pool, scanId: string, opts: { complete: boolean }) => Promise<unknown>
  evaluateGate: (db: pg.Pool, scanId: string) => Promise<VerdictDetails>
  enqueueAiTask: (db: Queryable, req: AiTaskRequest) => Promise<string | null>
  /** A : planification ; reçoit enqueueScan (contrat 4) et ne lève jamais. */
  runProjectSchedules: (db: pg.Pool, now: Date, enqueue: typeof enqueueScan) => Promise<unknown>
  /** 0.5, contrat 14 : sortie CycloneDX d'un module (SBOM de Syft, lien Dependency-Track) ; lève si elle est invalide. */
  ingestSbomOutput?: (db: pg.Pool, args: { scanId: string, projectId: string, moduleId: string, resultDir: string, path: string }) => Promise<unknown>
  /** 0.5, chantier D : I11 (index reach-index) et I18 (licences du SBOM) après le verdict ; ne lève jamais. */
  enqueueAfterVerdict?: (db: Queryable, args: { scanId: string, projectId: string, scansDir: string }) => Promise<unknown>
  /** P1 (1.2) : zones critiques et score de criticité des résultats, après le verdict ; ne lève jamais. */
  recordCriticality?: (db: pg.Pool, args: { scanId: string, projectId: string, scansDir: string }) => Promise<unknown>
  /** 1.6.3 (Q6) : validité des secrets relevée hors ligne par secret-check ; ne lève jamais. */
  recordSecretValidity?: (db: pg.Pool, args: { scanId: string, projectId: string, scansDir: string }) => Promise<unknown>
  /** 1.6.4 (Q4) : production ou développement, d'après les verrous et les images ; ne lève jamais. */
  recordFindingScopes?: (db: pg.Pool, args: { scanId: string, projectId: string, scansDir: string }) => Promise<unknown>
  /** 1.6.8 (Q5) : fonction vulnérable d'une CVE appelée par le code ; ne lève jamais. */
  recordVulnerableCalls?: (db: pg.Pool, args: { scanId: string, projectId: string, scansDir: string }) => Promise<unknown>
  /** 1.6.14 (Q10) : défauts du code constatés aussi en ligne ; ne lève jamais. */
  recordProofs?: (db: pg.Pool, args: { projectId: string }) => Promise<unknown>
  /** 1.3.2 (W20) : composants du SBOM qu'aucune source de veille ne couvre, ajoutés à la couverture (G15). */
  recordWatchCoverage?: (db: pg.Pool, args: { scanId: string }) => Promise<unknown>
  /** 0.7, chantier D (contrat 33) : « nouveau » d'une PR relatif à sa base (G18). */
  applyPullRequestBaseline?: (db: pg.Pool, scanId: string) => Promise<unknown>
  /** 0.7, chantier D (contrats 30, 35) : statut, commentaire et annotations dans la forge ; ne lève jamais. */
  publishScan?: (db: pg.Pool, scanId: string, opts: { phase: 'pending' | 'early' | 'final', earlyReasons?: string[] }) => Promise<unknown>
}

/** Bouchon du contrat 6 : verdict non concluant, sans raison inventée. */
export async function pendingGate(db: Queryable, scanId: string): Promise<VerdictDetails> {
  const r = await db.query<{ gate_id: string, rules: unknown, plan_rules: unknown, plan: unknown }>(
    `SELECT s.gate_id, g.rules, s.plan -> 'gate' -> 'rules' AS plan_rules, s.plan
       FROM scans s JOIN gates g ON g.id = s.gate_id WHERE s.id = $1`, [scanId])
  const row = r.rows[0]
  // Règles affichées = règles appliquées : plancher des verrous du profil compris (G8).
  const rules = applyGateFloor(GateRules.parse(row?.plan_rules ?? row?.rules ?? {}), planGateFloor(row?.plan))
  return {
    verdict: 'inconclusive',
    gate_id: row?.gate_id ?? scanId,
    rules,
    evaluated_at: new Date().toISOString(),
    new_code_only: rules.new_code_only,
    counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    reasons: [],
    exceptions_applied: [],
  }
}

export const defaultIntegrations: Integrations = {
  decryptSecret: (db, credentialId) => decryptSecret(db, credentialId),
  ingestModuleOutputs: (db, args) => ingestModuleOutputs(db, args),
  finalizeScanFindings: (db, scanId, opts) => finalizeScanFindings(db, scanId, opts),
  evaluateGate: (db, scanId) => evaluateGate(db, scanId),
  enqueueAiTask,
  enqueueAfterVerdict,
  recordCriticality,
  recordSecretValidity,
  recordFindingScopes,
  recordVulnerableCalls,
  recordProofs,
  // 1.3.5 (W11) : alertes de la forge que l'analyse ne voit pas, dans la même étape.
  recordWatchCoverage: async (db, args) => {
    await recordWatchCoverage(db, args)
    await recordForgeAlertCoverage(db, args)
  },
  runProjectSchedules: (db, now, enqueue) => runProjectSchedules(db, now, enqueue).catch((err: unknown) => {
    console.error('[schedule]', (err as Error)?.message)
    return undefined
  }),
  ingestSbomOutput: (db, args) => ingestSbomFile(db, args),
  applyPullRequestBaseline: (db, scanId) => applyPullRequestBaseline(db, scanId),
  publishScan: (db, scanId, opts) => publishScan(db, scanId, opts),
}
