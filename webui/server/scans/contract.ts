// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Tâches et résultats échangés avec scanoria-runner (contrat 8,
// scan-job.schema.json et scan-result.schema.json). Les contraintes zod
// reprennent exactement celles des schémas JSON (tests/unit/worker-contract).

import { z } from 'zod'
import { COMMIT_RE, ERROR_CLASSES } from '#shared/analysis'
import { CVE_ID_RE, MAX_CHECK_CVES } from '#shared/online-cves'
import { VERSION_KEY_RE, VERSION_PATH_RE } from '#shared/online-version'
import { HTTP_METHODS } from '../surface/methods'
import { MODULE_ID_RE, TIMESTAMP_RE, UUID_V4_RE } from '#shared/schemas'

export const GIT_URL_RE = /^(https:\/\/[^?#@\s]+|ssh:\/\/[A-Za-z0-9._-]+@[^?#\s]+|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^?#\s]+)$/
export const GIT_REF_RE = /^[A-Za-z0-9._/-]+$/
export const GIT_REF_FORBIDDEN_RE = /(^-|\.\.|\/\/|@\{)/
export const RESULT_PATH_RE = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/
export const RESULT_PATH_FORBIDDEN_RE = /(^|\/)\.\.?(\/|$)/
export const ERROR_CODE_RE = /^E_[A-Z_]+$/
export const DIGEST_RE = /^sha256:[0-9a-f]{64}$/
export const SSH_KEY_RE = /^-{5}BEGIN OPENSSH PRIVATE KEY-{5}/

const uuid = z.string().regex(UUID_V4_RE)
const timestamp = z.string().regex(TIMESTAMP_RE)
const moduleId = z.string().regex(MODULE_ID_RE)
const resultPath = z.string().max(255).regex(RESULT_PATH_RE).refine(p => !RESULT_PATH_FORBIDDEN_RE.test(p))

/** purl d'une tâche de re-corrélation : forme bornée, sans espace ni caractère de contrôle. */
export const SBOM_PURL_RE = /^pkg:[a-z][a-z0-9.+-]{0,31}\/[\x21-\x7e]{1,1000}$/
export const SBOM_JOB_MAX_COMPONENTS = 20_000
const sbomPurl = z.string().max(1024).regex(SBOM_PURL_RE)

export const gitRef = z.string().min(1).max(255).regex(GIT_REF_RE).refine(r => !GIT_REF_FORBIDDEN_RE.test(r))

const tokenCredential = z.strictObject({
  kind: z.literal('token'),
  username: z.string().max(255).regex(/^[^:\s]+$/).optional(),
  token: z.string().min(1).max(4096).regex(/^[\x21-\x7e]+$/),
})
const sshCredential = z.strictObject({
  kind: z.literal('ssh-key'),
  private_key: z.string().max(16384).regex(SSH_KEY_RE),
  known_hosts: z.string().min(1).max(16384),
})
export const jobCredential = z.union([z.null(), tokenCredential, sshCredential])
export type JobCredential = z.infer<typeof jobCredential>

/** 0.7 (A, contrat 34) : référence d'un jeu de règles dans la tâche et dans le résultat. */
const RULESET_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/
export const RULESET_ENGINES = ['opengrep', 'semgrep', 'gitleaks', 'checkov', 'kics', 'promptfoo'] as const
const resultRuleset = z.strictObject({
  slug: z.string().regex(RULESET_SLUG_RE),
  version: z.number().int().min(1),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
})
const jobRuleset = resultRuleset.extend({ engine: z.enum(RULESET_ENGINES) })
/** 0.7 (contrat 33) : chemin relatif d'un fichier modifié, sans « . », « .. » ni contrôle. */
export const MAX_CHANGED_FILES = 3000
// eslint-disable-next-line no-control-regex
const changedFile = z.string().min(1).max(1024).regex(/^[^/\u0000-\u001F\u007F][^\u0000-\u001F\u007F]*$/)
  .refine(p => !p.split('/').some(s => s === '' || s === '.' || s === '..'))

/** 0.9 (C, H8) : tâche Renovate (scan-job.schema.json, propriété remediation). */
export const REMEDIATION_DATASOURCES = ['npm', 'pypi', 'go', 'maven', 'crate', 'nuget', 'packagist'] as const
const hostName = z.string().min(1).max(253).regex(/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/)
export const remediationJob = z.strictObject({
  platform: z.enum(['forgejo', 'github', 'gitlab']),
  endpoint: z.string().max(2048).regex(/^https:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?(\/[A-Za-z0-9._~/-]*)?$/),
  repository: z.string().min(3).max(255).regex(/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+){1,4}$/),
  base_branch: gitRef,
  token: z.string().min(1).max(4096).regex(/^[\x21-\x7e]+$/),
  hosts: z.array(hostName).max(16).refine(l => new Set(l).size === l.length),
  registries: z.array(z.strictObject({
    datasource: z.enum(REMEDIATION_DATASOURCES),
    url: z.string().max(512).regex(/^https:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?(\/[A-Za-z0-9._~/%-]*)?$/),
  })).max(10).optional(),
  packages: z.array(z.strictObject({
    datasource: z.enum(REMEDIATION_DATASOURCES),
    name: z.string().min(1).max(214).regex(/^[A-Za-z0-9@][A-Za-z0-9@._/:+-]*$/),
    fixed: z.string().min(1).max(64).regex(/^[A-Za-z0-9][A-Za-z0-9.+_-]*$/),
    priority: z.number().int().min(0).max(100),
  })).min(1).max(50),
  max_prs: z.number().int().min(1).max(20).optional(),
  /** H5 : âge minimal (jours) d'une version proposée, sauf priorité ≥ 90 (malveillant, KEV). */
  min_release_age_days: z.number().int().min(1).max(365).optional(),
})
export type RemediationJob = z.infer<typeof remediationJob>

export const scanJobSchema = z.strictObject({
  schema: z.literal(1),
  id: uuid,
  scan_id: uuid,
  // Facultatif (0.4, contrat 12) : clé de projet des scanners reliés à un service.
  project_id: uuid.optional(),
  created_at: timestamp,
  source: z.union([
    z.strictObject({
      kind: z.literal('git'),
      url: z.string().max(2048).regex(GIT_URL_RE),
      ref: gitRef,
      // Facultatif (0.4) : branche par défaut du projet, pour scan.refs « default-branch ».
      default_branch: gitRef.optional(),
      commit: z.string().regex(COMMIT_RE).optional(),
      history: z.enum(['shallow', 'full']),
      credential: jobCredential.optional(),
    }),
    z.strictObject({ kind: z.literal('archive'), upload_id: uuid }),
    // 0.5 (B, contrat 16) : re-corrélation ; le runner écrit lui-même le SBOM à partir de ces purl.
    z.strictObject({ kind: z.literal('sbom'), scan_id: uuid, components: z.array(sbomPurl).min(1).max(SBOM_JOB_MAX_COMPONENTS) }),
    // 0.10 (B, H10) : image de registre déposée en archive OCI par la console, vérifiée par empreinte par le runner.
    z.strictObject({ kind: z.literal('image'), stage_id: uuid, digest: z.string().regex(/^sha256:[0-9a-f]{64}$/) }),
  ]),
  // 0.6 (V4, contrat 21) : le runner peut reprendre une sortie du cache de résultats.
  cache: z.boolean().optional(),
  // 0.7 (D, contrat 33) : fichiers modifiés d'une PR, lus par les modules scan.incremental (G18).
  changed_files: z.array(changedFile).max(MAX_CHANGED_FILES).optional(),
  // 0.7 (K2, K4) : commit de base d'une PR ; diff calculé par le runner pour les modules scan.pr_diff.
  pr_base: z.string().regex(COMMIT_RE).optional(),
  modules: z.array(z.strictObject({
    id: moduleId,
    version: z.string().min(1).max(64),
    options: z.record(z.string(), z.unknown()).optional(),
    // 0.6 (B, contrats 24 et 25) : version figée ou candidate d'un essai.
    image_digest: z.string().regex(/^sha256:[0-9a-f]{64}$/).optional(),
    // 0.6 (V3, V5) : modules de la tâche à terminer avant celui-ci.
    after: z.array(moduleId).max(64).refine(l => new Set(l).size === l.length).optional(),
    // 0.7 (A, contrat 34) : jeux de règles G4 retenus par le plan (contenu dans jobs/rulesets/<sha256>).
    rulesets: z.array(jobRuleset).max(16).optional(),
  })).min(1).max(64).refine(list => new Set(list.map(m => JSON.stringify(m))).size === list.length),
  // 0.6 (B, contrat 25) : analyse d'essai F13.
  trial: z.boolean().optional(),
  // 0.9 (C, contrat 46) : vérification d'un correctif IA ; diff revalidé et appliqué par le runner.
  verify: z.boolean().optional(),
  patch: z.strictObject({ diff: z.string().min(1).max(65536), target_path: changedFile }).optional(),
  // 0.9 (C, H8) : exécution de Renovate ; le runner construit lui-même sa configuration.
  remediation: remediationJob.optional(),
  // 0.10 (A, contrats 49 et 50) : cible DAST autorisée ; adresses relues par le runner dans l'enregistrement root.
  dast: z.strictObject({
    target_id: uuid,
    url: z.string().max(512).regex(/^https?:\/\/[^/@\s]+(\/\S*)?$/),
    mode: z.enum(['passive', 'active']),
    auth_header: z.string().min(3).max(4096).regex(/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}: ?[ -~]{1,4000}$/).optional(),
    // 1.6.17 (T10) : CVE de la veille à vérifier, pour le seul module nuclei ; only : contrôle ciblé.
    cves: z.strictObject({ only: z.boolean(), items: z.array(z.string().regex(CVE_ID_RE)).min(1).max(MAX_CHECK_CVES) }).optional(),
    // 1.6.18 (T9) : fichiers publics des releases et source déclarée de la version, pour le seul module online-check.
    version: z.strictObject({
      files: z.array(z.array(z.string().regex(VERSION_PATH_RE)).min(1).max(2)).max(40),
      source: z.strictObject({ path: z.string().regex(VERSION_PATH_RE), key: z.string().max(200).regex(VERSION_KEY_RE).optional() }).optional(),
    }).optional(),
    // 1.6.9 (T4) : routes du code, pour le seul module online-check.
    routes: z.strictObject({
      commit: z.string().regex(/^[0-9a-f]{40}$/),
      items: z.array(z.strictObject({ method: z.enum(HTTP_METHODS), path: z.string().max(300).regex(/^\/\S*$/), auth: z.enum(['seen', 'not-seen']).optional() })).max(400),
    }).optional(),
    // 1.6.7 (T3) : compte de test, connecté par le seul navigateur confiné.
    login: z.strictObject({
      username: z.string().min(1).max(254), password: z.string().min(1).max(1024),
      path: z.string().max(512).regex(/^\/[!-~]*$/), marker: z.string().min(3).max(120),
    }).optional(),
    // 1.6.15 (T6) : second compte, pour le seul module roles-check.
    login2: z.strictObject({
      username: z.string().min(1).max(254), password: z.string().min(1).max(1024),
      path: z.string().max(512).regex(/^\/[!-~]*$/), marker: z.string().min(3).max(120), rights: z.enum(['lower', 'same']),
    }).optional(),
  }).optional(),
}).superRefine((job, ctx) => {
  const single = job.modules.length === 1 && job.cache === false && job.source.kind === 'git'
  if ((job.patch !== undefined) !== (job.verify === true) || (job.verify && !single)) {
    ctx.addIssue({ code: 'custom', message: 'a verification task carries one patch, one module and no cache' })
  }
  if (job.remediation && (!single || job.patch)) ctx.addIssue({ code: 'custom', message: 'a remediation task runs one module, without patch' })
})
export type ScanJob = z.infer<typeof scanJobSchema>

const runnerError = z.strictObject({
  code: z.string().regex(ERROR_CODE_RE),
  class: z.enum(ERROR_CLASSES),
  message: z.string().max(2000),
})
export type RunnerError = z.infer<typeof runnerError>

export const RESULT_MODULE_STATUSES = ['ok', 'error', 'timeout', 'oom', 'invalid-output', 'missing', 'skipped', 'not-applicable'] as const
const cacheKey = z.string().regex(/^[0-9a-f]{64}$/)

/** 1.1.43 : une étape du navigateur confiné, relevée par son courtier (jamais de contenu de page). */
export const browserStepSchema = z.strictObject({
  t: z.string().max(40).optional(),
  action: z.string().regex(/^([a-z]{1,16}|\?)$/),
  ok: z.boolean(),
  path: z.string().max(200).optional(),
  origin: z.enum(['explore', 'probe', 'model']).optional(),
  shot: z.string().regex(/^[0-9]{4}\.jpg$/).optional(),
  // 1.1.44 : détail de l'étape, masqué par le courtier.
  kind: z.enum(['explore', 'headers', 'xss', 'xss-stored', 'sql', 'sql-baseline', 'redirect', 'model']).optional(),
  method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']).optional(),
  status: z.number().int().min(100).max(599).optional(),
  target: z.string().max(160).optional(),
  value: z.string().max(300).optional(),
  url: z.string().max(300).optional(),
  dialog: z.string().max(120).optional(),
  note: z.string().max(200).optional(),
  error: z.string().max(160).optional(),
})
export type BrowserStep = z.infer<typeof browserStepSchema>

export const scanResultSchema = z.strictObject({
  schema: z.literal(1),
  id: uuid,
  scan_id: uuid,
  status: z.enum(['ok', 'error']),
  error: runnerError.nullable().optional(),
  started_at: timestamp,
  finished_at: timestamp,
  source: z.strictObject({
    kind: z.enum(['git', 'archive', 'sbom', 'image']),
    commit: z.string().regex(COMMIT_RE).nullable(),
    history: z.enum(['shallow', 'full', 'none']),
    files: z.number().int().min(0),
    bytes: z.number().int().min(0),
    skipped: z.array(z.strictObject({
      path: z.string().max(1024),
      reason: z.enum(['size', 'symlink', 'special', 'limit']),
    })).max(1000),
    // 0.6 (chantier C, contrat 22) : exclusions communes (G15), répertoire de travail (V9), miroir Git (V2).
    excluded: z.array(z.strictObject({
      pattern: z.string().min(1).max(100),
      count: z.number().int().min(1),
    })).max(100).optional(),
    workdir: z.enum(['tmpfs', 'disk']).optional(),
    mirror: z.enum(['hit', 'fetched', 'created', 'ephemeral']).optional(),
    // 0.6 (V4, V6) : empreinte du contenu de /src et détection par clés.
    tree: cacheKey.optional(),
    detection: z.record(z.string(), z.unknown()).optional(),
  }),
  modules: z.array(z.strictObject({
    id: moduleId,
    version: z.string().max(64),
    status: z.enum(RESULT_MODULE_STATUSES),
    error: runnerError.nullable().optional(),
    image_digest: z.string().regex(DIGEST_RE).nullable(),
    feeds: z.array(z.strictObject({
      id: moduleId,
      version: z.string().max(128).nullable(),
      // 0.6 (V7, G11) : répertoire de la version de la base montée pour cette analyse.
      revision: z.string().regex(/^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$/).optional(),
      updated_at: timestamp.nullable(),
    })),
    started_at: timestamp.nullable().optional(),
    finished_at: timestamp.nullable().optional(),
    exit_code: z.number().int().nullable().optional(),
    outputs: z.strictObject({ sarif: resultPath.optional(), cyclonedx: resultPath.optional() }),
    log: resultPath.nullable(),
    stats: z.strictObject({
      duration_ms: z.number().int().min(0).optional(),
      peak_memory_mb: z.number().int().min(0).optional(),
      cpu_ms: z.number().int().min(0).optional(),
    }).optional(),
    // 0.6 : clé sous laquelle ranger la sortie (V4), sortie reprise du cache, entrée lue et repli SBOM (V3).
    cache_key: cacheKey.optional(),
    reused_from: cacheKey.optional(),
    input: z.enum(['src', 'sbom']).optional(),
    resolution: z.enum(['online', 'offline', 'failed']).optional(),
    sbom_fallback: z.boolean().optional(),
    // 0.7 (A, contrat 34) : jeux de règles montés sous /rules.
    rulesets: z.array(resultRuleset).max(16).optional(),
    // 0.7 (contrat 32) : module relié au relais IA (manifeste réellement lancé).
    ai_relay: z.boolean().optional(),
    // 0.10 (A, contrat 50, G11) : cible visée, mode effectif et adresses réellement ouvertes.
    dast: z.strictObject({
      target_id: uuid,
      url: z.string().max(512),
      mode: z.enum(['passive', 'active']),
      addresses: z.array(z.string().max(15)).max(8),
      port: z.number().int().min(1).max(65535),
    }).optional(),
    // 1.1 (contrat 60) : navigateur confiné, nombres d'actions seulement (jamais leur contenu).
    browser: z.strictObject({
      actions: z.number().int().min(0),
      refused: z.number().int().min(0),
      // 1.1.43 : journal par étape (chemin de page seulement) et captures gardées sous <module>/browser/.
      shots: z.number().int().min(0).max(500).optional(),
      steps: z.array(browserStepSchema).max(500).optional(),
    }).optional(),
  })).max(64),
})
export type ScanResult = z.infer<typeof scanResultSchema>
export type ScanResultModule = ScanResult['modules'][number]

/** Capacité publiée par le runner (/run/scanoria/runner.json). */
export const runnerStateSchema = z.object({
  slots: z.number().int().min(0).max(1024),
  busy: z.number().int().min(0).max(1024),
  updated_at: timestamp,
})
export type RunnerState = z.infer<typeof runnerStateSchema>
