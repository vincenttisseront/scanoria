// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Intégration contre un vrai PostgreSQL 16 (DATABASE_URL) : migrations,
// lanceur migrate.mjs, contraintes, audit en ajout seul, comptes, sessions,
// verrouillage, premier administrateur.

import { execFile } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, MIGRATIONS_DIR, createTestDatabase, type TestDatabase } from '../helpers/db'
import { applyMigrations, loadMigrationsFromDir, prepareMigrations } from '../../migrate.mjs'
import { hashPassword } from '../../server/utils/password'
import { authenticate, countActiveAdmins, createUser, deleteUser, UsernameTakenError } from '../../server/utils/users'
import { createSession, resolveSession, revokeSession, revokeUserSessions } from '../../server/utils/sessions'
import { getAuthSettings, clearSettingsCache } from '../../server/utils/settings'
import { listAudit, writeAudit } from '../../server/utils/audit'
import { consumeBootstrapAdmin } from '../../server/utils/bootstrap'

const run = promisify(execFile)
const WEBUI = fileURLToPath(new URL('../../', import.meta.url))

describe.skipIf(!DATABASE_URL)('base de la console (PostgreSQL réel)', () => {
  let db: TestDatabase

  beforeAll(async () => {
    db = await createTestDatabase()
  })
  afterAll(async () => {
    await db?.drop()
  })

  describe('re-corrélation (009, 011)', () => {
    it('supprimer l’analyse source supprime ses re-corrélations, et une re-corrélation exige sa source', async () => {
      const q = db.pool
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles ORDER BY slug LIMIT 1`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('recorr', 'recorr', 'archive', $1, $2) RETURNING id`, [p, g])).rows[0]!.id
      const mk = async (n: number, trigger: string, source: string | null) => (await q.query<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, sbom_source)
         VALUES ($1, $2, $3, 10, 'main', $4, $5, $6) RETURNING id`, [project, n, trigger, p, g, source])).rows[0]!.id
      const src = await mk(1, 'manual', null)
      const rec = await mk(2, 'recorrelate', src)
      await expect(mk(3, 'recorrelate', null)).rejects.toThrow(/scans_recorrelate_source/)
      await expect(mk(4, 'manual', src)).rejects.toThrow(/scans_recorrelate_source/)
      await q.query('DELETE FROM scans WHERE id = $1', [src])
      expect((await q.query('SELECT 1 FROM scans WHERE id = $1', [rec])).rowCount).toBe(0)
      await q.query('DELETE FROM projects WHERE id = $1', [project])
    })
  })

  describe('socle 0.7 (013)', () => {
    it('exceptions : demande sans décision, personne ne décide de sa propre demande', async () => {
      const q = db.pool
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles ORDER BY slug LIMIT 1`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('socle07', 'socle07', 'archive', $1, $2) RETURNING id`, [p, g])).rows[0]!.id
      const u = (await q.query<{ id: number }>(`INSERT INTO users (username, role, kind, password_hash) VALUES ('agent07', 'operator', 'agent', $1) RETURNING id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id
      const legacy = (await q.query<{ status: string, decided_at: Date | null }>(
        `INSERT INTO exceptions (project_id, kind, target, reason, expires_on) VALUES ($1, 'path', '{"path": "tests/**"}', 'motif', current_date + 30) RETURNING status, decided_at`, [project])).rows[0]!
      expect(legacy.status).toBe('approved')
      expect(legacy.decided_at).not.toBeNull()
      const req = (await q.query<{ id: string }>(
        `INSERT INTO exceptions (project_id, kind, target, reason, expires_on, created_by, status, decided_at, requested_via, requester_is_human)
         VALUES ($1, 'path', '{"path": "docs/**"}', 'motif', current_date + 30, $2, 'requested', NULL, 'pr-comment', false) RETURNING id`, [project, u])).rows[0]!.id
      await expect(q.query(`UPDATE exceptions SET status = 'approved', decided_at = now(), decided_by = $2 WHERE id = $1`, [req, u]))
        .rejects.toThrow(/exceptions_not_self_decided/)
      await expect(q.query(`UPDATE exceptions SET status = 'approved' WHERE id = $1`, [req])).rejects.toThrow(/exceptions_decision/)
      await expect(q.query(`INSERT INTO exceptions (project_id, kind, target, reason, expires_on, status) VALUES ($1, 'path', '{"path": "x"}', 'motif', current_date + 1, 'requested')`, [project]))
        .rejects.toThrow(/exceptions_decision/)
      await q.query('DELETE FROM projects WHERE id = $1', [project])
      await q.query('DELETE FROM users WHERE id = $1', [u])
    })

    it('résultats IA, profils hiérarchiques et PR incrémentale', async () => {
      const q = db.pool
      const ent = (await q.query<{ id: string }>(`INSERT INTO profiles (slug, level) VALUES ('ent07', 'enterprise') RETURNING id`)).rows[0]!.id
      await expect(q.query(`INSERT INTO profiles (slug, level) VALUES ('team07', 'team')`)).rejects.toThrow(/profiles_level_parent/)
      await expect(q.query(`INSERT INTO profiles (slug, level, parent_id) VALUES ('ent07b', 'enterprise', $1)`, [ent])).rejects.toThrow(/profiles_level_parent/)
      await q.query(`INSERT INTO profiles (slug, level, parent_id) VALUES ('team07', 'team', $1)`, [ent])
      await expect(q.query('DELETE FROM profiles WHERE id = $1', [ent])).rejects.toThrow(/foreign key/)
      await q.query(`DELETE FROM profiles WHERE slug IN ('team07', 'ent07')`)
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles ORDER BY slug LIMIT 1`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('socle07b', 'socle07b', 'archive', $1, $2) RETURNING id`, [p, g])).rows[0]!.id
      await expect(q.query(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, incremental) VALUES ($1, 1, 'webhook', 70, 'main', $2, $3, true)`, [project, p, g]))
        .rejects.toThrow(/scans_incremental_pr/)
      await q.query(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, incremental, pull_request)
        VALUES ($1, 2, 'webhook', 70, 'refs/pull/7/head', $2, $3, true, '{"number": 7, "base_sha": "${'a'.repeat(40)}"}')`, [project, p, g])
      await expect(q.query(`INSERT INTO ai_calls (kind, outcome, via) VALUES ('x', 'ok', 'relay')`)).rejects.toThrow(/ai_calls_relay_module/)
      await q.query(`INSERT INTO ai_calls (kind, outcome, via, module_id) VALUES ('x', 'ok', 'relay', 'kodus')`)
      await q.query('DELETE FROM projects WHERE id = $1', [project])
    })
  })

  describe('0.7 (014 profils, 015 forges)', () => {
    it('hiérarchie des profils sans cycle, archivage', async () => {
      const q = db.pool
      const ent = (await q.query<{ id: string }>(`INSERT INTO profiles (slug, level) VALUES ('ent14', 'enterprise') RETURNING id`)).rows[0]!.id
      const team = (await q.query<{ id: string }>(`INSERT INTO profiles (slug, level, parent_id) VALUES ('team14', 'team', $1) RETURNING id`, [ent])).rows[0]!.id
      const proj = (await q.query<{ id: string }>(`INSERT INTO profiles (slug, level, parent_id) VALUES ('proj14', 'project', $1) RETURNING id`, [team])).rows[0]!.id
      await q.query(`INSERT INTO profiles (slug, level, parent_id) VALUES ('proj14b', 'project', $1)`, [ent])
      await expect(q.query(`INSERT INTO profiles (slug, level, parent_id) VALUES ('team14b', 'team', $1)`, [team])).rejects.toThrow(/profiles_parent_level|higher level/)
      await expect(q.query(`INSERT INTO profiles (slug, level, parent_id) VALUES ('team14c', 'team', $1)`, [proj])).rejects.toThrow(/higher level/)
      await expect(q.query(`UPDATE profiles SET parent_id = $1 WHERE id = $2`, [proj, team])).rejects.toThrow(/higher level/)
      await expect(q.query(`UPDATE profiles SET level = 'project' WHERE id = $1`, [team])).rejects.toThrow(/lower level/)
      await q.query(`UPDATE profiles SET archived_at = now() WHERE id = $1`, [proj])
      await q.query(`DELETE FROM profiles WHERE slug IN ('proj14', 'proj14b')`)
      await q.query(`DELETE FROM profiles WHERE slug IN ('team14', 'ent14')`)
    })

    it('G9 : profils par déclencheur par défaut posés sur les projets existants', async () => {
      const q = db.pool
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles WHERE slug = 'complet'`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, profile_release_id) VALUES ('socle14', 'socle14', 'archive', $1, $2, $1) RETURNING id`, [p, g])).rows[0]!.id
      const sql = readFileSync(new URL('../../server/db/migrations/014_profiles.sql', import.meta.url), 'utf8')
      await q.query(sql.slice(sql.indexOf('UPDATE projects p')))
      const r = (await q.query<{ pr: string, nightly: string, release: string }>(
        `SELECT pr.slug AS pr, n.slug AS nightly, r.slug AS release FROM projects x
           JOIN profiles pr ON pr.id = x.profile_pr_id JOIN profiles n ON n.id = x.profile_nightly_id JOIN profiles r ON r.id = x.profile_release_id
          WHERE x.id = $1`, [project])).rows[0]!
      expect(r).toEqual({ pr: 'rapide', nightly: 'complet', release: 'complet' })
      await q.query('DELETE FROM projects WHERE id = $1', [project])
    })

    it('jetons de forge et suspension des projets', async () => {
      const q = db.pool
      const kinds = (await q.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = 'forge_apps_kind'`)).rows[0]!.def
      for (const k of ['github-app', 'forgejo-oauth', 'gitlab-oauth', 'forgejo-token', 'gitlab-token']) expect(kinds).toContain(`'${k}'`)
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles ORDER BY slug LIMIT 1`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('socle15', 'socle15', 'archive', $1, $2) RETURNING id`, [p, g])).rows[0]!.id
      await expect(q.query(`UPDATE projects SET suspended_at = now() WHERE id = $1`, [project])).rejects.toThrow(/projects_suspension/)
      await expect(q.query(`UPDATE projects SET suspended_at = now(), suspended_reason = 'console' WHERE id = $1`, [project])).rejects.toThrow(/suspended_reason/)
      await q.query(`UPDATE projects SET suspended_at = now(), suspended_reason = 'forge-archived' WHERE id = $1`, [project])
      await q.query(`UPDATE projects SET suspended_at = NULL, suspended_reason = NULL WHERE id = $1`, [project])
      await q.query('DELETE FROM projects WHERE id = $1', [project])
    })

    it('demande validate-ruleset (017) acceptée, types de 012 conservés', async () => {
      const def = (await db.pool.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = 'helper_requests_type_check'`)).rows[0]!.def
      for (const t of ['validate-ruleset', 'prefetch-images', 'start-trial', 'set-hostname', 'package-dates']) expect(def).toContain(`'${t}'`)
    })

    it('inventaire des agents (016) : cadres connus, taille bornée, suppression en cascade', async () => {
      const q = db.pool
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles ORDER BY slug LIMIT 1`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('socle16', 'socle16', 'archive', $1, $2) RETURNING id`, [p, g])).rows[0]!.id
      const scan = (await q.query<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id) VALUES ($1, 1, 'manual', 5, 'main', $2, $3) RETURNING id`, [project, p, g])).rows[0]!.id
      const ins = (fw: string[], inv: string) => q.query(
        `INSERT INTO agent_inventories (scan_id, project_id, module_version, frameworks, inventory) VALUES ($1, $2, '0.1.0', $3, $4::jsonb)`, [scan, project, fw, inv])
      await expect(ins(['inconnu'], '{}')).rejects.toThrow(/agent_inventories_frameworks_check/)
      await expect(ins(['crewai'], '[]')).rejects.toThrow(/agent_inventories_inventory_check/)
      await expect(ins(['crewai'], JSON.stringify({ x: 'a'.repeat(1048576) }))).rejects.toThrow(/agent_inventories_inventory_check/)
      await ins(['langgraph', 'crewai'], '{"agents": []}')
      await q.query('DELETE FROM projects WHERE id = $1', [project])
      expect((await q.query('SELECT 1 FROM agent_inventories WHERE scan_id = $1', [scan])).rowCount).toBe(0)
    })
  })

  describe('socle 0.8 (018 release)', () => {
    const fixture = async (slug: string) => {
      const q = db.pool
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles WHERE slug = 'release'`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const project = (await q.query<{ id: string, release_mode: string, release_patterns: string[], autonomous_chain: boolean }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ($1, $1, 'archive', $2, $3)
         RETURNING id, release_mode, release_patterns, autonomous_chain`, [slug, p, g])).rows[0]!
      const scan = (await q.query<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id) VALUES ($1, 1, 'release', 1, 'v1.0.0', $2, $3) RETURNING id`,
        [project.id, p, g])).rows[0]!.id
      return { project, scan }
    }
    const sha = 'a'.repeat(40)
    const sig = 'A'.repeat(86) + '=='

    it('mode de release par défaut tiré, motifs v*, chaîne autonome désactivée', async () => {
      const { project } = await fixture('socle18a')
      expect(project).toMatchObject({ release_mode: 'pull', release_patterns: ['v*'], autonomous_chain: false })
      await expect(db.pool.query(`UPDATE projects SET release_mode = 'auto' WHERE id = $1`, [project.id])).rejects.toThrow(/release_mode/)
      await db.pool.query(`INSERT INTO release_candidates (project_id, tag, commit_sha, source) VALUES ($1, 'v1.0.0', $2, 'pull')`, [project.id, sha])
      await expect(db.pool.query(`INSERT INTO release_candidates (project_id, tag, commit_sha, source) VALUES ($1, 'v1.0.0', $2, 'push')`, [project.id, sha])).rejects.toThrow(/release_candidates_pkey/)
      await db.pool.query('DELETE FROM projects WHERE id = $1', [project.id])
    })

    it('rapport de release : signé complet, puis immuable', async () => {
      const q = db.pool
      const { project, scan } = await fixture('socle18b')
      const ins = (status: string, signature: string | null) => q.query(
        `INSERT INTO release_reports (scan_id, project_id, tag, commit_sha, report, report_sha256, status, signature, key_fingerprint, signed_at)
         VALUES ($1, $2, 'v1.0.0', $3, '{"verdict":"passed"}', $4, $5, $6, $7, $8)`,
        [scan, project.id, sha, 'b'.repeat(64), status, signature, signature ? 'c'.repeat(64) : null, signature ? new Date() : null])
      await expect(ins('signed', null)).rejects.toThrow(/release_reports_signed/)
      await expect(ins('pending', 'pas-une-signature')).rejects.toThrow(/release_reports_signature_check/)
      await ins('pending', null)
      await q.query(`UPDATE release_reports SET status = 'signed', signature = $2, key_fingerprint = $3, signed_at = now() WHERE scan_id = $1`, [scan, sig, 'c'.repeat(64)])
      await expect(q.query(`UPDATE release_reports SET report = '{"verdict":"failed"}' WHERE scan_id = $1`, [scan])).rejects.toThrow(/immutable/)
      await q.query('DELETE FROM projects WHERE id = $1', [project.id])
      expect((await q.query('SELECT 1 FROM release_reports WHERE scan_id = $1', [scan])).rowCount).toBe(0)
    })

    it('VEX : statuts OpenVEX, not_affected justifié, source cohérente', async () => {
      const q = db.pool
      const { project } = await fixture('socle18c')
      const ins = (status: string, justification: string | null, source = 'import') => q.query(
        `INSERT INTO vex_statements (project_id, vuln_id, product, status, justification, source) VALUES ($1, 'CVE-2026-0001', 'pkg:npm/exemple@1.0.0', $2, $3, $4)`,
        [project.id, status, justification, source])
      await expect(ins('not_affected', null)).rejects.toThrow(/vex_not_affected_justified/)
      await expect(ins('ignored', null)).rejects.toThrow(/vex_statements_status_check/)
      await expect(ins('affected', null, 'exception')).rejects.toThrow(/vex_exception_source/)
      await ins('not_affected', 'vulnerable_code_not_in_execute_path')
      await ins('under_investigation', null)
      await expect(q.query(`UPDATE exceptions SET vex_status = 'ignored' WHERE false`)).resolves.toBeDefined()
      const def = (await q.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = 'exceptions_vex_status_check'`)).rows[0]!.def
      expect(def).toContain(`'not_affected'`)
      await q.query('DELETE FROM projects WHERE id = $1', [project.id])
    })

    it('simulation de gate, OIDC, intégration, attestations et déploiements', async () => {
      const q = db.pool
      const { project, scan } = await fixture('socle18d')
      await expect(q.query(`INSERT INTO gate_simulations (project_id, rules, since, origin, status) VALUES ($1, '{}', now(), 'manual', 'done')`, [project.id])).rejects.toThrow(/gate_simulations_done/)
      await q.query(`INSERT INTO gate_simulations (project_id, rules, since, origin, status) VALUES ($1, '{}', now(), 'ai', 'pending')`, [project.id])
      await expect(q.query(`INSERT INTO oidc_issuers (kind, issuer, audience) VALUES ('github', 'http://ci.exemple.test', 'scanoria')`)).rejects.toThrow(/oidc_issuers_issuer_check/)
      const issuer = (await q.query<{ id: string }>(`INSERT INTO oidc_issuers (kind, issuer, audience) VALUES ('forgejo', 'https://forge.exemple.test/api/actions', 'scanoria') RETURNING id`)).rows[0]!.id
      await q.query(`INSERT INTO oidc_bindings (issuer_id, project_id, repository) VALUES ($1, $2, 'equipe/depot')`, [issuer, project.id])
      // 019 : identifiant immuable du dépôt, numérique seulement.
      await q.query(`INSERT INTO oidc_bindings (issuer_id, project_id, repository, repository_id) VALUES ($1, $2, 'equipe/epingle', '123456')`, [issuer, project.id])
      await expect(q.query(`INSERT INTO oidc_bindings (issuer_id, project_id, repository, repository_id) VALUES ($1, $2, 'equipe/piege', 'equipe/depot')`, [issuer, project.id])).rejects.toThrow(/oidc_bindings_repository_id_check/)
      await expect(q.query(`UPDATE oidc_bindings SET repository_id = '' WHERE repository = 'equipe/depot'`)).rejects.toThrow(/oidc_bindings_repository_id_check/)
      await expect(q.query(`INSERT INTO integration_requests (project_id, kind, state) VALUES ($1, 'branch-protection', 'applied')`, [project.id])).rejects.toThrow(/integration_protection_decided/)
      await q.query(`INSERT INTO integration_requests (project_id, kind, state) VALUES ($1, 'ci-pr', 'open')`, [project.id])
      await expect(q.query(`INSERT INTO integration_requests (project_id, kind, state) VALUES ($1, 'ci-pr', 'proposed')`, [project.id])).rejects.toThrow(/integration_requests_active/)
      await expect(q.query(`INSERT INTO attestations (scan_id, subject_name, subject_digest, predicate_type, status) VALUES ($1, 'registre.exemple.test/app', $2, 'https://in-toto.io/attestation/scai/v0.3', 'signed')`, [scan, 'sha256:' + 'd'.repeat(64)])).rejects.toThrow(/attestations_signed/)
      await expect(q.query(`INSERT INTO deploy_targets (project_id, kind, environment, config, auto_merge) VALUES ($1, 'cd-trigger', 'production', '{}', true)`, [project.id])).rejects.toThrow(/deploy_auto_merge_gitops/)
      const target = (await q.query<{ id: string }>(`INSERT INTO deploy_targets (project_id, kind, environment, config) VALUES ($1, 'cd-trigger', 'production', '{"workflow":"deploy.yml"}') RETURNING id`, [project.id])).rows[0]!.id
      await expect(q.query(`INSERT INTO deployments (target_id, scan_id, status) VALUES ($1, $2, 'refused')`, [target, scan])).rejects.toThrow(/deployments_refused/)
      await expect(q.query(`INSERT INTO deployments (target_id, scan_id, status, external_url) VALUES ($1, $2, 'running', 'http://ci.exemple.test/1')`, [target, scan])).rejects.toThrow(/deployments_external_url_check/)
      await q.query(`INSERT INTO deployments (target_id, scan_id, status, refused_reason) VALUES ($1, $2, 'refused', 'verdict-not-passed')`, [target, scan])
      await q.query('DELETE FROM projects WHERE id = $1', [project.id])
      await q.query('DELETE FROM oidc_issuers WHERE id = $1', [issuer])
    })

    it('demandes de signature, jetons de CD et sujets IA (018)', async () => {
      const def = async (n: string) => (await db.pool.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = $1`, [n])).rows[0]!.def
      for (const t of ['sign-release-report', 'sign-attestation', 'validate-ruleset', 'set-hostname']) expect(await def('helper_requests_type_check')).toContain(`'${t}'`)
      for (const k of ['deploy-token', 'registry-token', 'oauth-secret']) expect(await def('credentials_kind_check')).toContain(`'${k}'`)
      for (const t of ['release', 'gate', 'query']) expect(await def('ai_tasks_subject_type_check')).toContain(`'${t}'`)
    })
  })

  describe('socle 0.6 (012)', () => {
    it('essais, résultats externes, statut not-applicable et réutilisation', async () => {
      const q = db.pool
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles ORDER BY slug LIMIT 1`)).rows[0]!.id
      const g = (await q.query<{ id: string, rules: Record<string, unknown> }>(`SELECT id, rules FROM gates WHERE slug = 'defaut'`)).rows[0]!
      expect(g.rules.feed_max_age_days).toBe(7)
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('socle06', 'socle06', 'archive', $1, $2) RETURNING id`, [p, g.id])).rows[0]!.id
      const digest = `sha256:${'a'.repeat(64)}`
      const trial = (await q.query<{ id: string }>(
        `INSERT INTO module_trials (module_id, from_version, to_version, to_digest) VALUES ('trivy', '1.0.0', '1.1.0', $1) RETURNING id`, [digest])).rows[0]!.id
      await expect(q.query(`INSERT INTO module_trials (module_id, from_version, to_version, to_digest) VALUES ('trivy', '1.0.0', '1.2.0', $1)`, [digest]))
        .rejects.toThrow(/module_trials_running_idx/)
      const mk = async (n: number, trigger: string, trialId: string | null, ext: string | null) => (await q.query<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, trial_id, external_source)
         VALUES ($1, $2, $3, 5, 'main', $4, $5, $6, $7::jsonb) RETURNING id`, [project, n, trigger, p, g.id, trialId, ext])).rows[0]!.id
      const t = await mk(1, 'trial', trial, null)
      await expect(mk(2, 'trial', null, null)).rejects.toThrow(/scans_trial_id/)
      await expect(mk(3, 'manual', trial, null)).rejects.toThrow(/scans_trial_id/)
      await mk(4, 'external', null, '{"tool": "outil-interne", "format": "sarif"}')
      await expect(mk(5, 'external', null, null)).rejects.toThrow(/scans_external_source/)
      await expect(mk(6, 'manual', null, '{"tool": "x"}')).rejects.toThrow(/scans_external_source/)
      await q.query(`INSERT INTO result_cache (cache_key, module_id, image_digest, results_count) VALUES ($1, 'trivy', $2, 0)`, ['b'.repeat(64), digest])
      await q.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status, reused_from) VALUES ($1, 'trivy', '1.1.0', 'ok', $2)`, [t, 'b'.repeat(64)])
      await q.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'hadolint', '2.0.0', 'not-applicable')`, [t])
      await q.query('DELETE FROM result_cache')
      expect((await q.query(`SELECT reused_from FROM scan_modules WHERE scan_id = $1 AND module_id = 'trivy'`, [t])).rows[0].reused_from).toBeNull()
      await q.query('DELETE FROM module_trials WHERE id = $1', [trial])
      expect((await q.query('SELECT 1 FROM scans WHERE id = $1', [t])).rowCount).toBe(0)
      await expect(q.query(`INSERT INTO self_vulns (subject, vuln_id, purl, severity) VALUES ('module:Trivy', 'CVE-2026-0001', 'pkg:npm/x', 'high')`))
        .rejects.toThrow(/self_vulns_subject_check/)
      await q.query('DELETE FROM projects WHERE id = $1', [project])
    })
  })

  describe('socle 0.9 (020)', () => {
    const fixture = async (slug: string) => {
      const q = db.pool
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles WHERE slug = 'release'`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ($1, $1, 'archive', $2, $3) RETURNING id`, [slug, p, g])).rows[0]!.id
      const finding = (await q.query<{ id: string }>(
        `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title) VALUES ($1, $2, 'gitleaks', 'regle', 'secrets', 'high', 'titre') RETURNING id`,
        [project, slug.padEnd(64, '0').replace(/[^0-9a-f]/g, 'a')])).rows[0]!.id
      return { project, finding }
    }
    const credential = async (kind: string) => (await db.pool.query<{ id: string }>(
      `INSERT INTO credentials (kind, secret_enc, hint) VALUES ($1, '\\x01', '…') RETURNING id`, [kind])).rows[0]!.id
    const hash = 'e'.repeat(64)

    it('notifications : webhook avec secret, abonnement unique, envoi dédupliqué', async () => {
      const q = db.pool
      const { project } = await fixture('socle20a')
      await expect(q.query(`INSERT INTO notification_channels (kind, name, config) VALUES ('webhook', 'sans-secret', '{}')`)).rejects.toThrow(/notification_webhook_secret/)
      const secret = await credential('webhook-secret')
      const ch = (await q.query<{ id: string }>(`INSERT INTO notification_channels (kind, name, config, credential_id) VALUES ('webhook', 'hook', '{"url":"https://hook.exemple.test/s"}', $1) RETURNING id`, [secret])).rows[0]!.id
      await q.query(`INSERT INTO notification_subscriptions (channel_id, event) VALUES ($1, 'gate.blocked')`, [ch])
      await expect(q.query(`INSERT INTO notification_subscriptions (channel_id, event) VALUES ($1, 'gate.blocked')`, [ch])).rejects.toThrow(/notification_subscriptions_unique/)
      await q.query(`INSERT INTO notification_subscriptions (channel_id, event, project_id) VALUES ($1, 'gate.blocked', $2)`, [ch, project])
      await expect(q.query(`INSERT INTO notification_subscriptions (channel_id, event) VALUES ($1, 'tout')`, [ch])).rejects.toThrow(/notification_subscriptions_event_check/)
      await q.query(`INSERT INTO notification_deliveries (channel_id, event, dedup_key, payload_sha256) VALUES ($1, 'gate.blocked', 'scan:1', $2)`, [ch, hash])
      await expect(q.query(`INSERT INTO notification_deliveries (channel_id, event, dedup_key, payload_sha256) VALUES ($1, 'gate.blocked', 'scan:1', $2)`, [ch, hash])).rejects.toThrow(/notification_deliveries_unique/)
      await expect(q.query(`UPDATE notification_deliveries SET status = 'sent' WHERE channel_id = $1`, [ch])).rejects.toThrow(/notification_sent_at/)
      // 021 : un envoi par destinataire, données effacées une fois l'envoi terminé.
      const admin = (await q.query<{ id: number }>(`INSERT INTO users (username, password_hash) VALUES ('socle21', $1) RETURNING id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id
      await q.query(`INSERT INTO notification_deliveries (channel_id, event, dedup_key, payload_sha256, user_id, data) VALUES ($1, 'gate.blocked', 'scan:1', $2, $3, '{"scan":1}')`, [ch, hash, admin])
      await expect(q.query(`UPDATE notification_deliveries SET status = 'sent', sent_at = now() WHERE user_id = $1`, [admin])).rejects.toThrow(/notification_data_cleared/)
      await q.query(`UPDATE notification_deliveries SET status = 'sent', sent_at = now(), data = NULL WHERE user_id = $1`, [admin])
      await expect(q.query(`INSERT INTO notification_deliveries (channel_id, event, dedup_key, payload_sha256, data) VALUES ($1, 'gate.blocked', 'scan:2', $2, '[]')`, [ch, hash])).rejects.toThrow(/notification_deliveries_data_check/)
      await q.query('DELETE FROM users WHERE id = $1', [admin])
      await q.query('DELETE FROM notification_channels WHERE id = $1', [ch])
      await q.query('DELETE FROM projects WHERE id = $1', [project])
    })

    it('rapport mensuel : premier du mois, unique par période et par portée, complet une fois fait', async () => {
      const q = db.pool
      await expect(q.query(`INSERT INTO monthly_reports (period) VALUES ('2026-11-15')`)).rejects.toThrow(/monthly_reports_period_check/)
      await q.query(`INSERT INTO monthly_reports (period) VALUES ('2026-11-01')`)
      await expect(q.query(`INSERT INTO monthly_reports (period) VALUES ('2026-11-01')`)).rejects.toThrow(/monthly_reports_unique/)
      await expect(q.query(`UPDATE monthly_reports SET status = 'done' WHERE period = '2026-11-01'`)).rejects.toThrow(/monthly_reports_done/)
      await q.query(`DELETE FROM monthly_reports WHERE period = '2026-11-01'`)
    })

    it('tickets : gestionnaire cohérent, un ticket par résultat, URL HTTPS', async () => {
      const q = db.pool
      const { project, finding } = await fixture('socle20b')
      await expect(q.query(`INSERT INTO ticket_trackers (kind, name) VALUES ('jira', 'jira-sans-url')`)).rejects.toThrow(/ticket_tracker_target/)
      await expect(q.query(`INSERT INTO ticket_trackers (kind, name, base_url) VALUES ('jira', 'jira-http', 'http://jira.exemple.test')`)).rejects.toThrow(/ticket_trackers_base_url_check/)
      const tr = (await q.query<{ id: string }>(`INSERT INTO ticket_trackers (kind, name, base_url) VALUES ('jira', 'jira', 'https://jira.exemple.test') RETURNING id`)).rows[0]!.id
      await q.query(`UPDATE projects SET ticket_tracker_id = $2, ticket_project_key = 'SEC' WHERE id = $1`, [project, tr])
      // 021 : gravité minimale des tickets automatiques, « high » par défaut.
      expect((await q.query<{ s: string }>(`SELECT ticket_min_severity AS s FROM projects WHERE id = $1`, [project])).rows[0]!.s).toBe('high')
      await q.query(`UPDATE projects SET ticket_min_severity = 'off' WHERE id = $1`, [project])
      await expect(q.query(`UPDATE projects SET ticket_min_severity = 'tout' WHERE id = $1`, [project])).rejects.toThrow(/ticket_min_severity/)
      const ins = (ext: string, url: string) => q.query<{ id: string }>(
        `INSERT INTO tickets (tracker_id, project_id, external_id, external_url, state, title) VALUES ($1, $2, $3, $4, 'open', 'titre') RETURNING id`, [tr, project, ext, url])
      await expect(ins('SEC-1', 'http://jira.exemple.test/SEC-1')).rejects.toThrow(/tickets_external_url_check/)
      const t1 = (await ins('SEC-1', 'https://jira.exemple.test/browse/SEC-1')).rows[0]!.id
      const t2 = (await ins('SEC-2', 'https://jira.exemple.test/browse/SEC-2')).rows[0]!.id
      await q.query(`INSERT INTO ticket_findings (ticket_id, finding_id, linked_by) VALUES ($1, $2, 'created')`, [t1, finding])
      await q.query(`UPDATE ticket_findings SET fixed_notified_at = now() WHERE ticket_id = $1`, [t1])
      await q.query(`UPDATE tickets SET verify_notified_at = now() WHERE id = $1`, [t1])
      await expect(q.query(`INSERT INTO ticket_findings (ticket_id, finding_id, linked_by) VALUES ($1, $2, 'similar')`, [t2, finding])).rejects.toThrow(/ticket_findings_one_ticket/)
      await q.query('DELETE FROM projects WHERE id = $1', [project])
      await q.query('DELETE FROM ticket_trackers WHERE id = $1', [tr])
    })

    it('remédiation : PR de correctif IA seulement après vérification, une seule active par résultat', async () => {
      const q = db.pool
      const { project, finding } = await fixture('socle20c')
      await expect(q.query(`INSERT INTO remediations (project_id, source, state) VALUES ($1, 'ai-fix', 'proposed')`, [project])).rejects.toThrow(/remediation_ai_finding/)
      await expect(q.query(`INSERT INTO remediations (project_id, source, finding_id, state, pr_external_id) VALUES ($1, 'ai-fix', $2, 'open', '7')`, [project, finding])).rejects.toThrow(/remediation_ai_verified/)
      await q.query(`INSERT INTO remediations (project_id, source, finding_id, state) VALUES ($1, 'ai-fix', $2, 'verifying')`, [project, finding])
      await expect(q.query(`INSERT INTO remediations (project_id, source, finding_id, state) VALUES ($1, 'ai-fix', $2, 'proposed')`, [project, finding])).rejects.toThrow(/remediations_ai_active/)
      // 021 : une dépendance par PR Renovate ouverte, diff gardé avec son empreinte, analyse de vérification rattachée.
      await expect(q.query(`INSERT INTO remediations (project_id, source, state) VALUES ($1, 'renovate', 'proposed')`, [project])).rejects.toThrow(/remediation_renovate_package/)
      const pkg = '{"ecosystem":"npm","name":"exemple","from":"1.0.0","to":"1.0.1"}'
      await q.query(`INSERT INTO remediations (project_id, source, state, pr_external_id, pr_url, package) VALUES ($1, 'renovate', 'open', '12', 'https://forge.exemple.test/pr/12', $2)`, [project, pkg])
      await expect(q.query(`INSERT INTO remediations (project_id, source, state, pr_external_id, package) VALUES ($1, 'renovate', 'open', '12', '{"ecosystem":"npm","name":"autre"}')`, [project])).rejects.toThrow(/remediations_pr/)
      await expect(q.query(`INSERT INTO remediations (project_id, source, state, package) VALUES ($1, 'renovate', 'proposed', $2)`, [project, pkg])).rejects.toThrow(/remediations_renovate_open/)
      await expect(q.query(`UPDATE remediations SET diff = 'x' WHERE source = 'ai-fix' AND project_id = $1`, [project])).rejects.toThrow(/remediation_diff_sha/)
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles WHERE slug = 'release'`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      await expect(q.query(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id) VALUES ($1, 1, 'verify', 1, 'main', $2, $3)`, [project, p, g])).rejects.toThrow(/scans_remediation_id/)
      const rem = (await q.query<{ id: string }>(`SELECT id FROM remediations WHERE source = 'ai-fix' AND project_id = $1`, [project])).rows[0]!.id
      await q.query(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, remediation_id) VALUES ($1, 1, 'verify', 1, 'main', $2, $3, $4)`, [project, p, g, rem])
      await q.query('DELETE FROM projects WHERE id = $1', [project])
    })

    it('runners, conversations, secrets, sujets IA et demandes du helper (020)', async () => {
      const q = db.pool
      const forge = (await q.query<{ id: string }>(`INSERT INTO forges (kind, name, base_url) VALUES ('github', 'gh-socle20', 'https://github.exemple.test') RETURNING id`)).rows[0]!.id
      await expect(q.query(`INSERT INTO runner_registrations (module_id, forge_id, scope, status) VALUES ('github-runner', $1, 'equipe/public', 'refused')`, [forge])).rejects.toThrow(/runner_refused/)
      await q.query(`INSERT INTO runner_registrations (module_id, forge_id, scope, status, refused_reason) VALUES ('github-runner', $1, 'equipe/public', 'refused', 'public-repository')`, [forge])
      const user = (await q.query<{ id: number }>(`INSERT INTO users (username, password_hash) VALUES ('socle20', $1) RETURNING id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id
      await expect(q.query(`INSERT INTO ai_conversations (user_id, context_type) VALUES ($1, 'project')`, [user])).rejects.toThrow(/ai_conversation_context/)
      const conv = (await q.query<{ id: string }>(`INSERT INTO ai_conversations (user_id, context_type) VALUES ($1, 'global') RETURNING id`, [user])).rows[0]!.id
      await expect(q.query(`INSERT INTO ai_messages (conversation_id, role, content) VALUES ($1, 'system', 'x')`, [conv])).rejects.toThrow(/ai_messages_role_check/)
      await q.query(`INSERT INTO ai_messages (conversation_id, role, content) VALUES ($1, 'user', 'Qui est touché par la CVE ?')`, [conv])
      await q.query('DELETE FROM users WHERE id = $1', [user])
      expect((await q.query('SELECT 1 FROM ai_messages m JOIN ai_conversations c ON c.id = m.conversation_id WHERE c.id = $1', [conv])).rowCount).toBe(0)
      await q.query('DELETE FROM forges WHERE id = $1', [forge])
      const def = async (n: string) => (await q.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = $1`, [n])).rows[0]!.def
      for (const k of ['smtp-password', 'tracker-token', 'runner-token', 'registry-token']) expect(await def('credentials_kind_check')).toContain(`'${k}'`)
      for (const s of ['remediation', 'report', 'conversation', 'ticket', 'gate']) expect(await def('ai_tasks_subject_type_check')).toContain(`'${s}'`)
      for (const t of ['register-runner', 'unregister-runner', 'sign-attestation']) expect(await def('helper_requests_type_check')).toContain(`'${t}'`)
    })
  })

  describe('socle 0.10 (022)', () => {
    it('cibles DAST, registres, catalogues privés, exports et surface', async () => {
      const q = db.pool
      const user = (await q.query<{ id: number }>(`INSERT INTO users (username, password_hash) VALUES ('socle22', $1) RETURNING id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id
      const target = (cols: string, vals: string) => q.query(
        `INSERT INTO dast_targets (name, url, owner, attestation, attested_by${cols}) VALUES ('recette-a', 'https://recette.exemple.test/', 'equipe', 'Attestation signée par le propriétaire', $1${vals})`, [user])
      await expect(target(', kind', ', \'ephemeral\'')).rejects.toThrow(/dast_target_ephemeral/)
      await expect(target(', mode', ', \'active\'')).rejects.toThrow(/dast_target_active_confirmed/)
      await target('', '')
      await expect(q.query(`INSERT INTO dast_targets (name, url, owner, attestation, attested_by) VALUES ('mauvaise', 'ftp://x', 'o', 'Attestation signée par le propriétaire', $1)`, [user])).rejects.toThrow(/dast_targets_url_check/)
      await expect(q.query(`INSERT INTO registries (name, kind, base_url) VALUES ('reg', 'oci', 'http://reg.exemple.test')`)).rejects.toThrow(/registries_base_url_check/)
      const reg = (await q.query<{ id: string }>(`INSERT INTO registries (name, kind, base_url) VALUES ('reg', 'harbor', 'https://reg.exemple.test') RETURNING id`)).rows[0]!.id
      const digest = `sha256:${'a'.repeat(64)}`
      await q.query(`INSERT INTO registry_images (registry_id, repository, digest) VALUES ($1, 'equipe/app', $2)`, [reg, digest])
      await expect(q.query(`INSERT INTO registry_images (registry_id, repository, digest) VALUES ($1, 'equipe/app', $2)`, [reg, digest])).rejects.toThrow(/registry_images_registry_id_repository_digest_key/)
      await expect(q.query(`INSERT INTO private_catalogs (name, public_key, fingerprint, added_by) VALUES ('ent', $1, 'xyz', $2)`, ['k'.repeat(80), user])).rejects.toThrow(/private_catalogs_fingerprint_check/)
      await q.query(`INSERT INTO private_catalogs (name, public_key, fingerprint, added_by) VALUES ('ent', $1, $2, $3)`, ['k'.repeat(80), 'b'.repeat(64), user])
      const def = async (n: string) => (await q.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = $1`, [n])).rows[0]!.def
      for (const k of ['target-auth', 'dojo-token']) expect(await def('credentials_kind_check')).toContain(`'${k}'`)
      expect(await def('ai_tasks_subject_type_check')).toContain('\'surface\'')
      for (const t of ['resolve-dast-target', 'set-private-catalog', 'register-runner']) expect(await def('helper_requests_type_check')).toContain(`'${t}'`)
      for (const t of ['dast', 'registry', 'verify']) expect(await def('scans_trigger_check')).toContain(`'${t}'`)
      for (const t of ['dast_targets', 'registries', 'private_catalogs']) await q.query(`DELETE FROM ${t}`)
      await q.query('DELETE FROM users WHERE id = $1', [user])
    })
  })

  describe('registres, analyses d\'images (023)', () => {
    it('un projet image exige un registre, une image est visée par empreinte', async () => {
      const q = db.pool
      const p = (await q.query<{ id: string }>(`SELECT id FROM profiles WHERE slug = 'conteneur'`)).rows[0]!.id
      const g = (await q.query<{ id: string }>(`SELECT id FROM gates WHERE slug = 'defaut'`)).rows[0]!.id
      const reg = (await q.query<{ id: string }>(`INSERT INTO registries (name, kind, base_url) VALUES ('reg-img', 'oci', 'https://reg.exemple.test') RETURNING id`)).rows[0]!.id
      await expect(q.query(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('img-sans', 'img', 'image', $1, $2)`, [p, g])).rejects.toThrow(/projects_registry_image/)
      await expect(q.query(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, registry_id) VALUES ('git-reg', 'g', 'archive', $1, $2, $3)`, [p, g, reg])).rejects.toThrow(/projects_registry_image/)
      const project = (await q.query<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, registry_id) VALUES ('img-reg', 'img', 'image', $1, $2, $3) RETURNING id`, [p, g, reg])).rows[0]!.id
      await expect(q.query(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, registry_id) VALUES ('img-reg2', 'img', 'image', $1, $2, $3)`, [p, g, reg])).rejects.toThrow(/projects_registry_id_key/)
      await expect(q.query(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('git-sans-url', 'g', 'git', $1, $2)`, [p, g])).rejects.toThrow(/projects_repo_required/)
      expect((await q.query<{ categories: string[] }>(`SELECT categories FROM profiles WHERE slug = 'conteneur' AND builtin`)).rows[0]!.categories.sort((a, b) => a.localeCompare(b))).toEqual(['container', 'sbom', 'sca'])
      await q.query('DELETE FROM registries WHERE id = $1', [reg])
      expect((await q.query('SELECT 1 FROM projects WHERE id = $1', [project])).rowCount).toBe(0)
    })
  })

  describe('profil dast (024)', () => {
    it('le profil intégré dast ne résout que la catégorie dast', async () => {
      const { rows } = await db.pool.query<{ builtin: boolean, categories: string[] }>(`SELECT builtin, categories FROM profiles WHERE slug = 'dast'`)
      expect(rows).toEqual([{ builtin: true, categories: ['dast'] }])
    })
  })

  describe('socle 1.0 (025)', () => {
    it('fournisseurs d\'identité, sauvegardes globales, canaux de supervision', async () => {
      const q = db.pool
      const def = async (n: string) => (await q.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = $1`, [n])).rows[0]!.def
      const user = (await q.query<{ id: number }>(`INSERT INTO users (username, password_hash) VALUES ('socle25', $1) RETURNING id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id
      // Un compte externe n'a pas de mot de passe local ; un compte local en a toujours un.
      await expect(q.query(`INSERT INTO users (username, auth_source, password_hash) VALUES ('ext25', 'ldap', $1)`, [await hashPassword('x-long-password-for-tests')])).rejects.toThrow(/users_external_no_password/)
      const ext = (await q.query<{ id: number }>(`INSERT INTO users (username, auth_source) VALUES ('ext25', 'oidc') RETURNING id`)).rows[0]!.id
      await expect(q.query(`INSERT INTO users (username, auth_source) VALUES ('loc25', 'local')`)).rejects.toThrow(/users_local_has_password/)
      await expect(q.query(`INSERT INTO auth_providers (kind, name, config) VALUES ('saml', 'idp', '{}')`)).rejects.toThrow(/auth_providers_kind_check/)
      const p1 = (await q.query<{ id: string }>(`INSERT INTO auth_providers (kind, name, config, enabled) VALUES ('oidc', 'idp-a', '{}', true) RETURNING id`)).rows[0]!.id
      await expect(q.query(`INSERT INTO auth_providers (kind, name, config, enabled) VALUES ('oidc', 'idp-b', '{}', true)`)).rejects.toThrow(/auth_providers_one_oidc/)
      await q.query(`INSERT INTO auth_providers (kind, name, config, enabled) VALUES ('ldap', 'annuaire', '{}', true)`)
      await q.query(`INSERT INTO user_identities (user_id, provider_id, subject) VALUES ($1, $2, 'sujet-1')`, [ext, p1])
      await expect(q.query(`INSERT INTO user_identities (user_id, provider_id, subject) VALUES ($1, $2, 'sujet-1')`, [user, p1])).rejects.toThrow(/user_identities_provider_id_subject_key/)
      await expect(q.query(`INSERT INTO backup_destinations (name, kind, config) VALUES ('nfs-1', 'ftp', '{}')`)).rejects.toThrow(/backup_destinations_kind_check/)
      await expect(q.query(`INSERT INTO backup_destinations (name, kind, config, retention_days) VALUES ('loc', 'local', '{}', 0)`)).rejects.toThrow(/retention_days/)
      const dest = (await q.query<{ id: string }>(`INSERT INTO backup_destinations (name, kind, config) VALUES ('loc', 'local', '{}') RETURNING id`)).rows[0]!.id
      await expect(q.query(`INSERT INTO backup_runs (destination_id, trigger, status) VALUES ($1, 'manual', 'succeeded')`, [dest])).rejects.toThrow(/backup_succeeded_complete/)
      await q.query(`INSERT INTO backup_runs (destination_id, trigger, status, size_bytes, sha256, finished_at) VALUES ($1, 'schedule', 'succeeded', 10, $2, now())`, [dest, 'c'.repeat(64)])
      for (const k of ['mattermost', 'teams', 'matrix', 'syslog']) expect(await def('notification_channels_kind_check')).toContain(`'${k}'`)
      for (const e of ['backup.failed', 'login.failed']) expect(await def('notification_subscriptions_event_check')).toContain(`'${e}'`)
      for (const k of ['ldap-bind', 'idp-secret', 'backup-key', 'smb-password', 's3-secret', 'matrix-token', 'target-auth']) expect(await def('credentials_kind_check')).toContain(`'${k}'`)
      for (const t of ['run-backup', 'restore-backup', 'test-backup-destination', 'configure-service-sso', 'set-private-catalog']) expect(await def('helper_requests_type_check')).toContain(`'${t}'`)
      await q.query('DELETE FROM backup_destinations WHERE id = $1', [dest])
      await q.query('DELETE FROM auth_providers')
      await q.query('DELETE FROM users WHERE id = ANY($1)', [[user, ext]])
    })
  })

  describe('export hebdomadaire (026)', () => {
    it('accepte l\'événement findings.weekly et garde les précédents', async () => {
      const q = db.pool
      const def = (await q.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = 'notification_subscriptions_event_check'`)).rows[0]!.def
      for (const e of ['findings.weekly', 'report.monthly', 'backup.failed', 'login.failed']) expect(def).toContain(`'${e}'`)
    })
  })

  describe('migrations', () => {
    it('crée toutes les tables et enregistre chaque migration avec son empreinte', async () => {
      const { rows } = await db.pool.query<{ table_name: string }>(
        `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY 1`,
      )
      expect(rows.map(r => r.table_name)).toEqual([
        'advisories_withdrawn', 'advisory_events', 'advisory_functions', 'agent_inventories', 'ai_cache', 'ai_calls', 'ai_conversations', 'ai_embeddings', 'ai_feedback', 'ai_messages',
        'ai_tasks', 'api_tokens', 'appliance_settings', 'attack_surfaces', 'attestations', 'audit_log', 'auth_providers', 'backup_destinations', 'backup_runs', 'canary_runs',
        'certfr_publications', 'content_detection', 'credentials', 'critical_chains', 'critical_paths', 'critical_runs', 'critical_zones', 'csaf_documents', 'csaf_not_affected',
        'dast_access', 'dast_accounts', 'dast_cve_checks', 'dast_facts', 'dast_monitor_runs', 'dast_monitoring', 'dast_targets', 'dast_version_sources', 'declared_products',
        'defectdojo_exports', 'deploy_targets', 'deployments', 'eol_products', 'exceptions', 'finding_criticality', 'finding_proofs', 'findings', 'forge_alert_state', 'forge_alerts',
        'forge_apps', 'forge_publications', 'forges', 'gate_simulations', 'gates', 'helper_requests', 'integration_requests', 'license_policies', 'local_findings', 'local_upload_tickets',
        'mcp_calls', 'mcp_oauth_clients', 'mcp_oauth_requests', 'mcp_oauth_tokens', 'mcp_scan_requests', 'mcp_tokens', 'module_samples', 'module_trials', 'monthly_reports',
        'notification_channels', 'notification_deliveries', 'notification_subscriptions', 'nvd_cpe_matches', 'nvd_cves', 'offline_bundles', 'oidc_bindings', 'oidc_issuers', 'owner_mappings',
        'package_latest', 'package_signals', 'private_catalogs', 'profile_rulesets', 'profiles', 'project_module_pins', 'project_sanitizers', 'projects', 'registries', 'registry_images',
        'release_candidates', 'release_public_files', 'release_reports', 'remediations', 'result_cache', 'roles', 'rule_demotions', 'ruleset_versions', 'rulesets', 'runner_registrations',
        'sanitizer_sets', 'sbom_components', 'sbom_edges', 'scan_findings', 'scan_modules', 'scans', 'schema_migrations', 'self_vulns', 'sessions', 'severity_maps', 'ticket_findings',
        'ticket_trackers', 'tickets', 'triage_rules', 'trusted_keys', 'update_history', 'upstream_releases', 'upstream_repos', 'user_identities', 'users', 'variant_rules', 'veille_alerts',
        'veille_digests', 'veille_watches', 'vex_statements', 'vuln_intel', 'webhook_deliveries',
      ])
      const mig = await db.pool.query('SELECT version, name, checksum FROM schema_migrations ORDER BY version')
      const files = loadMigrationsFromDir(MIGRATIONS_DIR)
      expect(files.map(f => f.name)).toEqual(['001_initial.sql', '002_modules.sql', '003_analyses.sql', '004_complements.sql', '005_upload_unique.sql', '006_modules_ia.sql', '007_reset_service_admin.sql', '008_refresh_feeds.sql', '009_sbom.sql', '010_ai_license.sql', '011_recorrelate_cascade.sql', '012_offline.sql', '013_triage_forges.sql', '014_profiles.sql', '015_forges.sql', '016_agent_inventories.sql', '017_validate_ruleset.sql', '018_release.sql', '019_oidc_repository_id.sql', '020_socle_09.sql', '021_notifications_tickets_remediation.sql', '022_socle_010.sql', '023_registry_images.sql', '024_profile_dast.sql', '025_socle_10.sql', '026_findings_weekly.sql', '027_ai_calls_detail.sql', '028_sbom_edges.sql', '029_findings_history_heuristics.sql', '030_ai_calls_timings.sql', '031_module_update_failed.sql', '032_module_update_policy.sql', '033_manage_dtrack.sql', '034_sonar_secrets_sast.sql', '035_critical_path.sql', '036_attack_paths.sql', '037_critical_chains.sql', '038_dast_target_name_reuse.sql', '039_veille.sql', '040_menace.sql', '041_veille_alertes.sql', '042_veille_produits.sql', '043_veille_csaf.sql', '044_veille_registres.sql', '045_veille_resume.sql', '046_remediation_dependabot.sql', '047_paquets_obsoletes.sql', '048_mcp.sql', '049_mcp_actions.sql', '050_mcp_oauth.sql', '051_resultats_annotes.sql', '052_analyse_locale.sql', '053_resultats_sans_objet.sql', '054_fiabilite_regles.sql', '055_acces_applications.sql', '056_chemin_donnee.sql', '057_surveillance_applications.sql', '058_validite_secrets.sql', '059_portee.sql', '060_fonctions_protection.sql', '061_comptes_de_test.sql', '062_fonctions_cve.sql', '063_releves_en_ligne.sql', '064_variantes.sql', '065_tls_dns_en_ligne.sql', '066_contre_expertise.sql', '067_preuves.sql', '068_second_compte.sql', '069_failles_exploitees.sql', '070_version_en_ligne.sql'])
      expect(mig.rows).toEqual(files.map((f, i) => ({ version: i + 1, name: f.name, checksum: f.checksum })))
    })

    it('est idempotente', async () => {
      const client = await db.pool.connect()
      try {
        expect(await applyMigrations(client, loadMigrationsFromDir(MIGRATIONS_DIR))).toEqual([])
      }
      finally {
        client.release()
      }
    })

    it('refuse une migration publiée puis modifiée, ou une base plus récente que le code', async () => {
      const client = await db.pool.connect()
      try {
        const tampered = prepareMigrations([{ name: '001_initial.sql', content: '-- modified\n' }])
        await expect(applyMigrations(client, tampered)).rejects.toThrow(/checksum mismatch/)
        await expect(applyMigrations(client, [])).rejects.toThrow(/unknown to this version/)
      }
      finally {
        client.release()
      }
    })

    it('annule une migration fautive en entier (transaction)', async () => {
      const client = await db.pool.connect()
      try {
        const shipped = loadMigrationsFromDir(MIGRATIONS_DIR)
        const num = (n: number) => String(n).padStart(3, '0')
        const broken = `${num(shipped.length + 1)}_broken.sql`
        const list = [
          ...shipped,
          ...prepareMigrations([
            ...shipped.map((_m, i) => ({ name: `${num(i + 1)}_x.sql`, content: '' })),
            { name: broken, content: 'CREATE TABLE half_done (id int); SELECT * FROM no_such_table;' },
          ]).slice(shipped.length),
        ]
        await expect(applyMigrations(client, list)).rejects.toThrow(new RegExp(`${broken} failed`))
        const t = await client.query(`SELECT to_regclass('public.half_done') AS t`)
        expect(t.rows[0].t).toBeNull()
        const v = await client.query('SELECT max(version) AS v FROM schema_migrations')
        expect(v.rows[0].v).toBe(shipped.length)
      }
      finally {
        client.release()
      }
    })

    it('migrate.mjs : code 0 sur une base neuve puis à jour, code 1 si une empreinte diffère', async () => {
      const fresh = await createTestDatabase({ migrate: false })
      const tmp = await mkdtemp(join(tmpdir(), 'scanoria-mig-'))
      try {
        const env = { ...process.env, NUXT_DATABASE_URL: fresh.url }
        const first = await run(process.execPath, [join(WEBUI, 'migrate.mjs')], { env })
        expect(first.stdout).toMatch(/applying 001_initial.sql/)
        const second = await run(process.execPath, [join(WEBUI, 'migrate.mjs')], { env })
        expect(second.stdout).toMatch(/0 applied now/)
        await writeFile(join(tmp, '001_initial.sql'), '-- not the released file\n')
        await expect(run(process.execPath, [join(WEBUI, 'migrate.mjs')], { env: { ...env, NUXT_MIGRATIONS_DIR: tmp } }))
          .rejects.toMatchObject({ code: 1 })
      }
      finally {
        await rm(tmp, { recursive: true, force: true })
        await fresh.drop()
      }
    })
  })

  describe('contraintes du schéma', () => {
    it('refuse un mot de passe hors format PHC, un nom invalide, un rôle inconnu', async () => {
      await expect(db.pool.query(`INSERT INTO users (username, password_hash) VALUES ('bob', 'plain')`)).rejects.toThrow()
      await expect(db.pool.query(`INSERT INTO users (username, password_hash) VALUES ('Bob', $1)`, [await hashPassword('x-long-password')])).rejects.toThrow()
      await expect(db.pool.query(`INSERT INTO users (username, role, password_hash) VALUES ('bob', 'root', $1)`, [await hashPassword('x-long-password')])).rejects.toThrow()
    })

    it('journal d’audit en ajout seul', async () => {
      await writeAudit(db.pool, { actor: { type: 'system' }, action: 'test.append', outcome: 'success', details: { password: 'hidden', n: 1 } })
      const { items } = await listAudit(db.pool, { limit: 10, offset: 0, action: 'test.' })
      expect(items).toHaveLength(1)
      expect(items[0]!.details).toEqual({ n: 1 })
      await expect(db.pool.query(`UPDATE audit_log SET outcome = 'failure'`)).rejects.toThrow(/append-only/)
    })

    it('supprime un compte qui figure dans le journal d’audit, sans toucher au journal', async () => {
      const carol = await createUser(db.pool, { username: 'carol', role: 'viewer', password: 'carol-long-password' })
      await writeAudit(db.pool, { actor: { type: 'user', userId: Number(carol.id), username: 'carol', ip: '192.0.2.20' }, action: 'auth.login', outcome: 'success' })
      expect(await deleteUser(db.pool, Number(carol.id))).toBe(true)
      const { items } = await listAudit(db.pool, { limit: 10, offset: 0, action: 'auth.login' })
      const row = items.find(i => i.actor_username === 'carol')
      expect(row).toBeDefined()
      expect(row!.actor_user_id).toBe(String(carol.id))
    })

    it('filtre le journal sans injection par le préfixe', async () => {
      const { items } = await listAudit(db.pool, { limit: 10, offset: 0, action: 'x\' OR 1=1 --' })
      expect(items).toEqual([])
    })
  })

  describe('comptes, sessions, verrouillage', () => {
    it('crée un compte et refuse un doublon', async () => {
      await createUser(db.pool, { username: 'alice', role: 'operator', password: 'alice-long-password' })
      await expect(createUser(db.pool, { username: 'alice', role: 'viewer', password: 'other-long-password' }))
        .rejects.toBeInstanceOf(UsernameTakenError)
    })

    it('authentifie puis verrouille après 5 échecs', async () => {
      clearSettingsCache()
      const settings = await getAuthSettings(db.pool, 0)
      expect(settings.lockoutThreshold).toBe(5)
      expect((await authenticate(db.pool, 'alice', 'alice-long-password', settings)).ok).toBe(true)
      expect(await authenticate(db.pool, 'nobody', 'whatever', settings)).toMatchObject({ ok: false, reason: 'unknown' })
      for (let i = 0; i < 4; i++) {
        expect(await authenticate(db.pool, 'alice', 'wrong', settings)).toMatchObject({ ok: false, reason: 'bad-password', lockedNow: false })
      }
      expect(await authenticate(db.pool, 'alice', 'wrong', settings)).toMatchObject({ ok: false, lockedNow: true })
      expect(await authenticate(db.pool, 'alice', 'alice-long-password', settings)).toMatchObject({ ok: false, reason: 'locked' })
      await db.pool.query(`UPDATE users SET locked_until = now() - interval '1 second' WHERE username = 'alice'`)
      expect((await authenticate(db.pool, 'alice', 'alice-long-password', settings)).ok).toBe(true)
    })

    it('ne stocke que l’empreinte du jeton ; révocation et compte désactivé', async () => {
      const settings = await getAuthSettings(db.pool, 0)
      const user = await db.pool.query<{ id: string }>(`SELECT id FROM users WHERE username = 'alice'`)
      const userId = Number(user.rows[0]!.id)
      const { token } = await createSession(db.pool, userId, settings, { ip: '192.0.2.10', userAgent: 'vitest' })
      const stored = await db.pool.query('SELECT token_hash FROM sessions WHERE user_id = $1', [userId])
      expect(stored.rows.some(r => r.token_hash === token)).toBe(false)
      const resolved = await resolveSession(db.pool, token, settings)
      expect(resolved?.user).toMatchObject({ username: 'alice', role: 'operator' })
      await revokeSession(db.pool, resolved!.tokenHash)
      expect(await resolveSession(db.pool, token, settings)).toBeNull()

      const second = await createSession(db.pool, userId, settings, {})
      await db.pool.query(`UPDATE users SET is_active = false WHERE id = $1`, [userId])
      expect(await resolveSession(db.pool, second.token, settings)).toBeNull()
      await db.pool.query(`UPDATE users SET is_active = true WHERE id = $1`, [userId])
      expect(await revokeUserSessions(db.pool, userId)).toBe(1)
      expect(await resolveSession(db.pool, second.token, settings)).toBeNull()
    })

    it('expire une session inactive', async () => {
      const settings = await getAuthSettings(db.pool, 0)
      const user = await db.pool.query<{ id: string }>(`SELECT id FROM users WHERE username = 'alice'`)
      const { token } = await createSession(db.pool, Number(user.rows[0]!.id), settings, {})
      await db.pool.query(`UPDATE sessions SET last_seen_at = now() - interval '2 hours' WHERE revoked_at IS NULL`)
      expect(await resolveSession(db.pool, token, settings)).toBeNull()
    })
  })

  describe('premier administrateur (bootstrap/admin.json)', () => {
    it('crée le compte s’il n’existe aucun administrateur, audite, supprime le fichier', async () => {
      const dir = await mkdtemp(join(tmpdir(), 'scanoria-boot-'))
      try {
        expect(await consumeBootstrapAdmin(db.pool, dir)).toBe('absent')
        expect(await countActiveAdmins(db.pool)).toBe(0)
        const hash = await hashPassword('first-admin-password')
        await writeFile(join(dir, 'admin.json'), JSON.stringify({ username: 'admin', password_hash: hash }), { mode: 0o600 })
        expect(await consumeBootstrapAdmin(db.pool, dir)).toBe('created')
        expect(await readdir(dir)).toEqual([])
        const settings = await getAuthSettings(db.pool, 0)
        expect((await authenticate(db.pool, 'admin', 'first-admin-password', settings)).ok).toBe(true)
        const audit = await listAudit(db.pool, { limit: 5, offset: 0, action: 'system.bootstrap-admin' })
        expect(audit.items[0]).toMatchObject({ outcome: 'success', actor_type: 'system' })

        await writeFile(join(dir, 'admin.json'), JSON.stringify({ username: 'other', password_hash: hash }))
        expect(await consumeBootstrapAdmin(db.pool, dir)).toBe('admin-exists')
        expect(await readdir(dir)).toEqual([])

        await writeFile(join(dir, 'admin.json'), JSON.stringify({ username: 'x', password_hash: 'plain' }))
        expect(await consumeBootstrapAdmin(db.pool, dir)).toBe('invalid')
        expect(await readdir(dir)).toEqual([])
      }
      finally {
        await rm(dir, { recursive: true, force: true })
      }
    })
  })
})
