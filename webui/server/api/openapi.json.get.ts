// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/openapi.json : description OpenAPI 3.1 minimale de l'API de la console.

import { defineEventHandler } from 'h3'
import { getConfig } from '../utils/config'
import { getRunningVersion } from '../utils/appliance'
import { PROJECT_OPS, projectSchemas } from '../projects/openapi'
import { VIGILANCE_OPS, vigilanceSchemas } from '../vigilance/openapi'
import { PROFILE_OPS, profileSchemas } from '../profiles/openapi'
import { RULESET_OPS, rulesetSchemas } from '../rulesets/openapi'
import { TRIAGE_OPS, triageSchemas } from '../findings/openapi-07'
import { CI_OPS, ciSchemas } from '../ci/openapi'
import { RELEASE_OPS, releaseSchemas } from '../release/openapi'
import { GATE_VEX_OPS, gateVexSchemas } from '../gates/openapi-08'
import { RUNNER_OPS, runnerSchemas } from '../runners/openapi'
import { REMEDIATION_OPS, remediationSchemas } from '../remediation/openapi'
import { NOTIFY_OPS } from '../notify/openapi'
import { TICKET_OPS, ticketSchemas } from '../tickets/openapi'
import { REGISTRY_OPS } from '../registries/openapi'
import { DAST_OPS, dastSchemas } from '../dast/openapi'
import { BACKUP_OPS, backupSchemas } from '../backup/openapi'
import { PRIVATE_CATALOG_OPS, privateCatalogSchemas } from '../catalog-private/openapi'
import { SURFACE_OPS, surfaceSchemas } from '../surface/openapi'
import { MONITORING_OPS } from '../metrics/openapi'
import { CRITICAL_OPS } from '../critical/openapi'
import { VEILLE_OPS } from '../veille/openapi'
import { SSO_OPS, ssoSchemas } from '../sso/openapi'
import { DTRACK_OPS, dtrackSchemas } from '../dtrack/openapi'
import { IDENTITY_OPS } from '../auth/openapi'
import { MCP_OPS } from '../mcp/openapi'

type Role = 'public' | 'viewer' | 'operator' | 'admin'

interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

const OPS: Record<string, Record<string, Op>> = {
  '/api/health': { get: { summary: 'Console health (status, version, db)', role: 'public' } },
  '/api/about': { get: { summary: 'Version, license and source code link (AGPL-3.0-or-later, section 13)', role: 'public' } },
  '/api/openapi.json': { get: { summary: 'This document', role: 'public' } },
  '/api/auth/login': { post: { summary: 'Local account login; sets the session cookie', role: 'public', body: 'Login' } },
  '/api/auth/logout': { post: { summary: 'Revoke the current session', role: 'viewer' } },
  '/api/auth/session': { get: { summary: 'Current user and CSRF token', role: 'public' } },
  '/api/auth/password': { post: { summary: 'Change own password', role: 'viewer', body: 'ChangePassword' } },
  '/api/account': { patch: { summary: 'Own preferences (locale, display name)', role: 'viewer', body: 'AccountUpdate' } },
  '/api/state': { get: { summary: 'State published by the root service (stale after 3 minutes)', role: 'viewer' } },
  '/api/users': {
    get: { summary: 'List users', role: 'admin' },
    post: { summary: 'Create a local user', role: 'admin', body: 'UserCreate', status: 201 },
  },
  '/api/users/{id}': {
    patch: { summary: 'Update a user (role, active, profile)', role: 'admin', body: 'UserUpdate' },
    delete: { summary: 'Delete a user', role: 'admin' },
  },
  '/api/users/{id}/password': { post: { summary: 'Reset a user password', role: 'admin', body: 'PasswordReset' } },
  '/api/audit': { get: { summary: 'Audit log (paginated, filters: action, outcome, actor)', role: 'operator' } },
  '/api/audit/{id}': { get: { summary: 'Audit entry detail', role: 'operator' } },
  '/api/requests': { get: { summary: 'Recent root service requests', role: 'operator' } },
  '/api/requests/{id}': { get: { summary: 'Root service request status and current step', role: 'viewer' } },
  '/api/system/hostname': { post: { summary: 'Request set-hostname', role: 'admin', body: 'set-hostname', status: 202 } },
  '/api/system/admin-networks': { post: { summary: 'Request set-admin-networks', role: 'admin', body: 'set-admin-networks', status: 202 } },
  '/api/system/selftest': { post: { summary: 'Request run-selftest', role: 'admin', body: 'run-selftest', status: 202 } },
  '/api/system/tls/ca': { get: { summary: 'Download the internal CA certificate (PEM)', role: 'viewer' } },
  '/api/system/tls/issue': { post: { summary: 'Request issue-certificate', role: 'admin', body: 'issue-certificate', status: 202 } },
  '/api/system/tls/import': { post: { summary: 'Request import-certificate', role: 'admin', body: 'import-certificate', status: 202 } },
  '/api/system/updates/check': { post: { summary: 'Request check-update', role: 'admin', body: 'check-update', status: 202 } },
  '/api/system/updates/apply': { post: { summary: 'Request apply-update (github or upload)', role: 'admin', body: 'apply-update', status: 202 } },
  '/api/system/updates/rollback': { post: { summary: 'Request rollback-update (N-1, database restored)', role: 'admin', body: 'rollback-update', status: 202 } },
  '/api/system/updates/policy': { post: { summary: 'Request set-update-policy', role: 'admin', body: 'set-update-policy', status: 202 } },
  '/api/system/updates/history': { get: { summary: 'Update and rollback history', role: 'viewer' } },
  '/api/system/updates/uploads': { post: { summary: 'Start a manual upload of release files', role: 'admin', status: 201 } },
  '/api/system/updates/uploads/{id}/{name}': {
    put: { summary: 'Upload one release file (raw body): release.json, SHA256SUMS, SHA256SUMS.sig, scanoria-X.Y.Z.tar.zst', role: 'admin', status: 201 },
  },
  '/api/system/offline': { get: { summary: 'Offline state: appliance key, trusted keys, exported bundles, schedule, mirror, Dependency-Track sources, history', role: 'operator' } },
  '/api/system/offline/keys': { post: { summary: 'Request trust-key (add a bundle signing key; fingerprint confirmed)', role: 'admin', body: 'trust-key', status: 202 } },
  '/api/system/offline/keys/remove': { post: { summary: 'Request trust-key (remove a bundle signing key)', role: 'admin', body: 'trust-key', status: 202 } },
  '/api/system/offline/export': { post: { summary: 'Request export-bundle (signed offline bundle, or size estimate with dry_run); 1.3.6 (W19): watch true adds every installed watch database (a never downloaded one is skipped and listed in watch_missing), modules may then be empty', role: 'admin', body: 'export-bundle', status: 202 } },
  '/api/system/offline/schedule': { post: { summary: 'Request export-bundle (periodic export settings)', role: 'admin', body: 'export-bundle', status: 202 } },
  '/api/system/offline/uploads': { post: { summary: 'Start the upload of an offline bundle', role: 'admin', status: 201 } },
  '/api/system/offline/uploads/{id}': { put: { summary: 'Upload the bundle archive (raw body, streamed, 64 GiB at most)', role: 'admin', status: 201 } },
  '/api/system/offline/import': { post: { summary: 'Request import-bundle (verified before any change)', role: 'admin', body: 'import-bundle', status: 202 } },
  '/api/system/offline/mirror': { post: { summary: 'Request set-mirror (declare or remove the mirror appliance, F17)', role: 'admin', body: 'set-mirror', status: 202 } },
  '/api/system/offline/bundles/{name}': { get: { summary: 'Download an exported bundle', role: 'admin' } },
  '/api/catalog': { get: { summary: 'Catalog modules, install state, compatibility, packs, dependency graph, recommended selection, operations', role: 'viewer' } },
  '/api/catalog/updates/policy': { post: { summary: 'Request set-module-update-policy (automatic module updates: off, scanners and feeds, or all; maintenance window; frozen modules)', role: 'admin', body: 'set-module-update-policy', status: 202 } },
  '/api/catalog/feeds/refresh': { post: { summary: 'Request refresh-feeds (download the vulnerability databases of installed feeds now)', role: 'admin', body: 'refresh-feeds', status: 202 } },
  '/api/catalog/refresh': { post: { summary: 'Request refresh-catalog (download and verify the signed index)', role: 'admin', body: 'refresh-catalog', status: 202 } },
  '/api/catalog/updates': { get: { summary: 'Module updates: installed version and digest against the signed catalogue, computed changes, release notes, risk, blockers, database age', role: 'viewer' } },
  '/api/catalog/plan': { post: { summary: 'Install plan without side effect: added dependencies, licenses to accept, resource checks', role: 'viewer', body: 'CatalogPlan' } },
  '/api/catalog/install': { post: { summary: 'Request install-modules for modules or a pack (409 E_PLAN when blocked)', role: 'admin', body: 'CatalogInstall', status: 202 } },
  '/api/catalog/modules/{id}': { get: { summary: 'Module detail: versions, options schema, state, plan, dependents, operations', role: 'viewer' } },
  '/api/catalog/modules/{id}/state': { post: { summary: 'Request set-module-state (enable or disable)', role: 'admin', body: 'ModuleState', status: 202 } },
  '/api/catalog/modules/{id}/update': { post: { summary: 'Request update-module (latest version by default)', role: 'admin', body: 'ModuleUpdate', status: 202 } },
  '/api/catalog/modules/{id}/uninstall': { post: { summary: 'Request uninstall-module (409 E_DEPENDENTS when another module needs it)', role: 'admin', body: 'ModuleUninstall', status: 202 } },
  '/api/catalog/modules/{id}/backup': { post: { summary: 'Request backup-module: database and volumes of a service or runner module (409 E_NOT_PERMANENT otherwise)', role: 'admin', body: 'ModuleBackup', status: 202 } },
  '/api/catalog/modules/{id}/restore': { post: { summary: 'Request restore-module from a listed backup of the installed version (404 E_BACKUP_NOT_FOUND, 409 E_BACKUP_INVALID)', role: 'admin', body: 'ModuleRestore', status: 202 } },
  '/api/catalog/modules/{id}/admin-password': { post: { summary: 'Request reset-service-admin: new random admin password of a service set up by the appliance (SonarQube, Dependency-Track, DefectDojo)', role: 'admin', status: 202 } },
  '/api/catalog/modules/{id}/admin-password/reveal': { post: { summary: 'Admin password of a finished reset-service-admin, returned once to its requester (410 E_GONE afterwards)', role: 'admin', body: 'AdminPasswordReveal' } },
  '/api/ai/status': { get: { summary: 'AI connector (external Ollama): pinned address, models chosen per task and why, testbed, circuit breaker, latency', role: 'operator' } },
  '/api/ai/queue': { get: { summary: 'AI queue explained: waiting tasks by class (service order), running task, next tasks, estimated time to drain', role: 'operator' } },
  '/api/ai/calls': { get: { summary: 'AI call log (metadata only, never content)', role: 'operator' } },
  '/api/ai/connector': { post: { summary: 'Request set-ai-endpoint: enable or change the Ollama connector (confirmed: true required)', role: 'admin', body: 'AiConnector', status: 202 } },
  '/api/ai/disconnect': { post: { summary: 'Request set-ai-endpoint: remove the connector and close its firewall rule', role: 'admin', status: 202 } },
  '/api/ai/probe': { post: { summary: 'Rediscover the models of the AI server', role: 'admin', status: 202 } },
  '/api/ai/connection-test': {
    post: { summary: 'Test the connection to the Ollama server now, step by step (addresses, TCP, TLS, version, models, minimal generation), run by scanoria-ai outside the queue; audited', role: 'admin', status: 202 },
    get: { summary: 'Latest connection test with its steps, the running AI service version and whether the service picked it up', role: 'operator' },
  },
  '/api/ai/models': { put: { summary: 'Choose the text generation model for all tasks (default), the embedding model (embedding) or a model per task; null goes back to automatic', role: 'admin', body: 'AiModels' } },
  '/api/ai/explain': { post: { summary: 'Interactive AI request: explanation (I2, I9), pre-triage (I3), scan summary (I5), secret type (I14), failure diagnosis (I15), rule translation (I17)', role: 'viewer', body: 'AiExplain', status: 202 } },
  '/api/ai/output': { get: { summary: 'Latest AI output for a finding, a scan or a rule key, marked as AI with model and digest, with the caller\'s feedback', role: 'viewer' } },
  '/api/ai/suggestions': { get: { summary: 'Latest AI pre-triage (I3) or secret type (I14) for up to 200 findings; suggestions only, never a status change', role: 'viewer' } },
  '/api/ai/rule-key': { get: { summary: 'Translation key (tool:version:rule) of a finding\'s rule (I17); null for secrets and opted-out projects', role: 'viewer' } },
  '/api/ai/feedback': { post: { summary: 'Thumbs up/down and optional correction on an AI output (I24); never sent to the model', role: 'viewer', body: 'AiFeedback' } },
  '/api/ai/agreement': { get: { summary: 'AI/human agreement over 90 days per task and model (I24), and per AI analysis module (confirmed vs rejected findings)', role: 'operator' } },
  '/api/ai/diagnosis/proposal': { get: { summary: 'Safe setting proposed for a failed scan (I15), recomputed from facts, never taken from the AI output', role: 'operator' } },
  '/api/ai/diagnosis/apply': { post: { summary: 'Apply the proposed module timeout (409 E_AI_STALE if it changed); audited', role: 'operator', body: 'AiDiagnosisApply' } },
  '/api/ai/similar': { get: { summary: 'Similar findings of the same project (I7, embeddings), with the state of the feature; a suggestion only, never part of the quality gate', role: 'viewer' } },
  '/api/ai/appliance/subjects': { get: { summary: 'Appliance subjects an AI diagnosis can explain now (I16): alerts, last failed self-test, failed updates and modules; empty without connector', role: 'admin' } },
  '/api/ai/appliance/diagnosis': {
    get: { summary: 'Latest AI diagnosis of an appliance subject (I16), marked as AI with model and digest; enabled false without connector', role: 'admin' },
    post: { summary: 'Request the AI diagnosis of an appliance subject (I16): masked, neutralised context of at most 16 KB; proposes one console action, never runs it', role: 'admin', body: 'AiApplianceDiagnosis', status: 202 },
  },
  '/api/ai/license-key': { get: { summary: 'Key (licence|project licence) of the AI explanation of a component licence (I18); null for opted-out projects', role: 'viewer' } },
  '/api/ai/search': {
    get: { summary: 'Natural-language search (I8): connector state, or the structured filters proposed for a phrase (subject_id), revalidated and limited to the caller\'s rights; never SQL', role: 'viewer' },
    post: { summary: 'Translate a phrase into structured filters of the Findings or Components pages (I8); 200 without connector', role: 'viewer', status: 202 },
  },
  '/api/ai/rules': {
    get: { summary: 'Rule generator (I12): connector state, or the rule proposed for a subject with its test on generated positive and negative samples', role: 'operator' },
    post: { summary: 'Generate an Opengrep rule, gitleaks pattern or Checkov policy from a finding, a code sample or a sentence (I12); 200 without connector', role: 'operator', status: 202 },
  },
  '/api/ai/rules/rulesets': { get: { summary: 'Managed rulesets (G4) a generated rule can be saved into, for its engine', role: 'admin' } },
  '/api/ai/rules/test': {
    get: { summary: 'Verdict of a generated rule test (I12) from its validate-ruleset request, which must carry exactly this rule and its samples; done false while running', role: 'operator' },
    post: { summary: 'Request validate-ruleset for a generated rule (I12): its engine runs it in a confined container on its positive and negative samples; follow with GET /api/requests/:id', role: 'admin', status: 202 },
  },
  '/api/ai/rules/save': { post: { summary: 'Save a generated rule whose test request passed (test_request_id) as a new ruleset version with origin ai, after explicit admin confirmation (I12); audited', role: 'admin' } },
  '/api/dns': { get: { summary: 'Last DNS check and records to create (<name> and *.<name>)', role: 'viewer' } },
  '/api/dns/check': { post: { summary: 'Request check-dns', role: 'admin', body: 'check-dns', status: 202 } },
  '/api/gates': {
    get: { summary: 'Quality gates with the number of assigned projects', role: 'viewer' },
    post: { summary: 'Create a quality gate by copying the rules of « defaut » (or copy_from)', role: 'admin', body: 'GateCreate', status: 201 },
  },
  '/api/gates/{id}': {
    get: { summary: 'Quality gate: rules, assigned projects, locked rules (H4, G13)', role: 'viewer' },
    patch: { summary: 'Update the rules (GateRules; block_malicious and inconclusive_blocks stay true)', role: 'admin', body: 'GateUpdate' },
    delete: { summary: 'Delete a gate (never the built-in one, never a gate in use)', role: 'admin', status: 204 },
  },
  '/api/gates/{id}/assign': { post: { summary: 'Assign the gate to a project (next scans)', role: 'admin', body: 'GateAssign' } },
  '/api/gates/projects/{id}': { get: { summary: 'CI integration of a project: gate, badge, active tokens', role: 'viewer' } },
  '/api/gates/client': { get: { summary: 'Download the scanoria-scan CI client (POSIX sh, curl, jq)', role: 'public' } },
  '/api/projects/{id}/tokens': {
    get: { summary: 'Project API tokens (prefix and dates, never the value)', role: 'operator' },
    post: { summary: 'Create a project API token scn_…; the value is returned once', role: 'operator', body: 'TokenCreate', status: 201 },
  },
  '/api/projects/{id}/tokens/{token}': { delete: { summary: 'Revoke a project API token', role: 'operator' } },
  '/api/projects/{id}/scans': {
    post: { summary: 'Queue a scan {ref, profile?, dast? {target_id, mode} (1.1.40: DAST target and mode; active needs an administrator session and a confirmed target, refusals 409 E_SCAN_REFUSED with reason)} → 202 {scan_id, number, url}; API token of the project (trigger api) or operator session', role: 'operator', body: 'ProjectScanCreate', status: 202, token: true },
  },
  '/api/projects/{id}/results': {
    post: { summary: 'Upload external results (J6): raw SARIF 2.1.0 or CycloneDX 1.5/1.6 body, 32 MiB max; query ref, commit, tool, version, category (default sast); creates an external scan, findings marked external, gate evaluated (not a release verdict) → 201 {scan_id, number, module, source, results, new, components, verdict}; 413 too large, 415 unknown format, 422 invalid document {issues}; 429 E_EXTERNAL_BUSY (one upload per project at a time, Retry-After)', role: 'operator', status: 201, token: true },
  },
  '/api/scans/{id}/verdict': {
    get: { summary: 'Scan state, verdict and ordered reasons (VerdictDetails), optional ai_summary (I9); ?locale=fr|en', role: 'viewer', token: true },
  },
  '/api/scans/{id}/report': {
    get: { summary: 'Scan report (§ 6.3): plain-language summary for non-technical readers (no AI), verdict, open problems of the consolidated view (F16), coverage, tools; optional AI summary (I5) marked; ?format=html (printable page, default) | pdf, ?locale=fr|en, ?download=true; never a secret value or code excerpt; audited', role: 'viewer' },
  },
  '/api/scans/{id}/fix-prompt': { get: { summary: 'Fix prompt of the problems to fix of a scan (1.4.14), highest priority first: { text, included, total } (at most 40 problems, the rest is counted; empty text when nothing is left to fix); same rules as /api/findings/{id}/fix-prompt; unconfirmed AI findings are left out', role: 'viewer' } },
  '/api/badges/{name}': { get: { summary: 'Latest verdict badge (appliance scans only, never an external upload), /api/badges/<project slug>.svg (404 unless enabled for the project)', role: 'public' } },
  '/api/badges/projects/{id}': { put: { summary: 'Enable or disable the public badge of a project (disabled by default)', role: 'operator', body: 'BadgeUpdate' } },
  ...PROJECT_OPS,
  ...VIGILANCE_OPS,
  ...PROFILE_OPS,
  ...RULESET_OPS,
  ...TRIAGE_OPS,
  ...CI_OPS,
  ...RELEASE_OPS,
  ...GATE_VEX_OPS,
  ...RUNNER_OPS,
  ...REMEDIATION_OPS,
  ...NOTIFY_OPS,
  ...MONITORING_OPS,
  ...CRITICAL_OPS,
  ...VEILLE_OPS,
  ...TICKET_OPS,
  ...REGISTRY_OPS,
  ...DAST_OPS,
  ...PRIVATE_CATALOG_OPS,
  ...SSO_OPS,
  ...DTRACK_OPS,
  ...SURFACE_OPS,
  ...BACKUP_OPS,
  ...IDENTITY_OPS,
  ...MCP_OPS,
  '/api/scans': {
    get: { summary: 'Scan queue (status=active, in worker order) or history (filters: project, status, verdict, trigger; paginated)', role: 'viewer' },
    post: { summary: 'Queue a manual scan {project_id, ref?, profile?}; 200 when merged into an identical queued scan', role: 'operator', body: 'ScanCreate', status: 202 },
  },
  '/api/scans/{id}': { get: { summary: 'Scan detail: status, frozen plan (G11), modules, coverage (G15), queue position, raw verdict; 1.0.8: live (runner progress while it runs: phase, module states, start and end, duration, error code, result count) and gap_hints (catalog modules that would cover each uncovered category)', role: 'viewer' } },
  '/api/scans/{id}/cancel': { post: { summary: 'Cancel a queued, dispatched or running scan (409 E_SCAN_STATE when finished)', role: 'operator' } },
  '/api/scans/{id}/retry': { post: { summary: 'Queue a new scan of the same project, ref and profile; 409 E_SCAN_SOURCE for a local code scan (its archive is deleted)', role: 'operator', status: 202 } },
  '/api/scans/{id}/replay': { post: { summary: 'Replay identically (G11): same commit and frozen plan', role: 'operator', status: 202 } },
  '/api/scans/{id}/browser': { get: { summary: '1.1.43: step log of the confined-browser modules of the scan (browser agent): time, action, success, page path, origin (explore, probe, model), screenshot name, and since 1.1.44 the step detail (element, value sent, URL, status, dialog, probe kind, model reason), masked by the broker; since 1.1.45, while the scan runs, the live log published by the runner (live: true); access audited once the scan is over → {live, modules: [{module_id, steps}]}', role: 'operator' } },
  '/api/scans/{id}/modules/{module}/shots/{shot}': { get: { summary: '1.1.43: screenshot of a confined-browser step (image/jpeg, taken by the broker, every input field masked)', role: 'operator' } },
  '/api/scans/{id}/modules/{module}/log': { get: { summary: 'Full module log (text/plain, G20): secrets masked, size bounded, truncation marked; audited', role: 'operator' } },
  '/api/scans/{id}/modules/{module}/live-log': { get: { summary: 'Tail of a module log while the scan runs (text/plain, at most 64 KiB, secrets masked); 204 when there is nothing to show yet or the scan has ended', role: 'operator' } },
  '/api/scans/{id}/activity': { get: { summary: 'Live activity journal of a scan (1.1.8), in chunks of at most 256 KiB: query attempt and offset (bytes), returns attempts, events (seq, ts, level, event code, module, data; container output lines for operators only), next offset, eof and live. Secrets masked by the runner and again by the console; nothing stored', role: 'viewer' } },
  '/api/usage/modules': { get: { summary: 'Real usage per installed module (F14) over 30 days and modules unused for N days (query unused_days, default 30); modules required by another are never unused', role: 'viewer' } },
  '/api/usage/modules/{id}': { get: { summary: 'Usage of one installed module (F14): scanner statistics, or memory, CPU and disk series over 7 and 30 days', role: 'viewer' } },
  '/api/health/scans': { get: { summary: 'Scan health per tool over 7 and 30 days (G20): failures by class, timeouts, out of memory, durations; recent failed scans', role: 'viewer' } },
  '/api/code-coverage': { get: { summary: '1.6.6: per project (project_id, or all active projects), from its latest finished scan of the default branch: for each detected language, the tools that have rules for it and their number, rules per flaw type, planted flaws found or missed, failed tools, and catalog modules that would cover it', role: 'viewer' } },
  '/api/ai/counter-review': {
    get: { summary: '1.6.12: counter-review of a code finding (subject_id, locale): two separate AI readings, one trying to refute it and one trying to prove it, and the conclusion computed from both without AI (check when they disagree). Changes nothing. Empty without the AI connector', role: 'viewer' },
    post: { summary: '1.6.12: ask for both readings (subject_id, locale); returns the queued task ids', role: 'viewer' },
  },
  '/api/ai/counter-reviews': { get: { summary: '1.6.12: open findings that have a counter-review, disagreements first (project_id, conclusion, limit, offset), with counts per conclusion', role: 'viewer' } },
  '/api/proofs': { get: { summary: '1.6.14: code flaws also observed on the running application (project_id optional), by same route and same weakness, or same CVE; level proven or probable. Per project, the number of flaws that could be observed online and what prevents it (no-application, never-reached, passive-only, no-routes). No link is never a claim that a flaw is harmless', role: 'viewer' } },
  '/api/variants': { get: { summary: '1.6.10: findings confirmed by a person (project_id optional) with the number of open findings that look like them, in the same project and in the others', role: 'viewer' } },
  '/api/variants/{id}': { get: { summary: '1.6.10: open findings that look like a confirmed one: same code pattern, rule kept for it, same weakness on the same call, or same rule. Other projects: metadata only, never code. Also similar findings already judged and rules kept', role: 'viewer' } },
  '/api/sanitizers': {
    get: { summary: '1.6.5: protection functions of projects (requested and approved, per language and CWE) and, with project_id, those suggested by its false positives', role: 'viewer' },
    post: { summary: '1.6.5: declare a protection function with a reason and an end date: approved at once for a human administrator, requested otherwise. From the next scan, Opengrep findings that go through it leave the todo view; the verdict does not change', role: 'operator' },
  },
  '/api/sanitizers/evidence': { post: { summary: '1.6.5: findings of the project whose data goes through a function (open, false_positive, real, examples). Nothing is written', role: 'operator' } },
  '/api/sanitizers/{id}/decision': { post: { summary: '1.6.5: approve or refuse a requested protection function, with a reason (human administrator)', role: 'admin' } },
  '/api/sanitizers/{id}': { delete: { summary: '1.6.5: withdraw a protection function (admin) or one\'s own request; its findings return to the todo view at once', role: 'operator' } },
  '/api/rule-reliability': { get: { summary: '1.5.0: measured reliability of tools and tool rules, from the judgements of people (confirmed, accepted or revoked = real; false positive), for one project (project_id) or the whole appliance: tools, rules (real, false_positive, bulk_false_positive set by triage rules and left out of the rate, open, state noisy | mixed | reliable | learning below min_judged) and demotions (rules set aside)', role: 'viewer' } },
  '/api/rule-reliability/rule': { get: { summary: '1.5.0: latest judgements of one rule (tool, rule_id, project_id) and the common folder of its false positives, if no real finding is in it', role: 'viewer' } },
  '/api/rule-reliability/demotions/simulate': { post: { summary: '1.5.0: effect of setting a rule aside (project_id or null, tool, rule_id): findings leaving the todo view, and those kept (critical, exploited, secret, blocking). Nothing is written', role: 'operator' } },
  '/api/rule-reliability/demotions': { post: { summary: '1.5.0: set a rule aside with a reason and an end date (admin when project_id is null). Its findings leave the todo view; the verdict does not change', role: 'operator' } },
  '/api/rule-reliability/demotions/{id}': { delete: { summary: '1.5.0: restore a rule set aside', role: 'operator' } },
  '/api/findings': { get: { summary: 'Unified findings (filters: project_id, scan_id, tool, severity, category, status, is_new, secret, malicious, q; 0.5: epss_min (0.01, 0.1, 0.5), kev=true, grouped=true for one row per correlation group (F16). grouped defaults to false in the API for backward compatibility; the console sends grouped=true by default. 1.4.11: with grouped=true, by_package=true gives one row per installed package version, with component (vulnerabilities, vuln_ids, tools, fix_version). 0.7: owner (CODEOWNERS owner) and mine=true (findings owned by the caller, through owner mappings) (F6). 1.1.26: tests=hide (default) | show | only: medium or lower code analysis findings in test files (left out of the verdict by the gate) are hidden unless the project gate counts tests; the response carries tests_hidden. 1.4.9: view=todo (default unless status or scan_id is given) | all | closed | to-revoke | annotated | not-applicable | demoted | already-fixed | awaiting-fix | dev-only | minor | practice: todo keeps the findings that need action; masked counts the others by reason (closed: false positive, accepted, fixed; annotated: suppressed in the source of the default branch; awaiting-fix: no fixed version known; minor: low or info, unless severity asks for them; 1.4.11: already-fixed: the installed version already contains the fix and only OSV-Scanner reports it; practice: code quality and infrastructure good practices, unless category=quality; 1.4.19: to-revoke: secret removed from the code but not yet recorded as revoked, unless secret=true or category=secrets; not-applicable: the rule does not apply to the line, judging by the code around it, not_applicable gives the reason; 1.5.0: demoted: tool rule set aside by a person, see /api/rule-reliability); critical, exploited, secret, malicious and verdict-blocking findings are never masked while open. The verdict does not depend on it. Each item carries mask_reason. Each item carries epss, epss_percentile (EPSS, FIRST.org), kev, kev_added, correlation_key, group, owners and triage_rule_id; 1.3.1: maturity (exploit maturity 0–3), exploited and threat (threat index 0–100); 1.6.3: secret_validity {state, expires_at} for secrets, read offline from their shape (module secret-check), and filter validity=usable | unusable | unknown; 1.6.8: vulnerable_call {state, source, note, functions, locations, tests_only}, vulnerable function named by the advisory and searched for in the code without running it, and filter call=called | imported | not-imported | unknown (never a claim that the finding is harmless); 1.6.14: proof (proven | probable | null), code flaw also observed on the running application, listed first when proven, and filter proof=proven | probable | any; endpoint {method, path, param, observed} of a dynamic finding; 1.6.4: scope {scope, reason, file} (production, development, not-shipped; null when nothing can be concluded, treated as shipped) read from lock files and Dockerfiles, filter scope=production | development | not-shipped | unknown, and mask reason dev-only (vulnerability of a development-only dependency, view=todo); paginated)', role: 'viewer' } },
  '/api/findings/export': { get: { summary: 'Findings view as a downloadable file (1.0.12): same filters as /api/findings without pagination, view included (1.4.9: todo by default, unless status or scan_id is given), format=csv|json|sarif (merged SARIF 2.1.0, one run per tool), delimiter=comma|semicolon for CSV; grouped defaults to true here (consolidated view, one row per correlation group with the tools that confirm it); scan_id limits the export to one scan. At most 20,000 rows, flagged truncated. CSV cells that would start a spreadsheet formula are prefixed with an apostrophe. Never a secret value; audited', role: 'viewer' } },
  '/api/findings/summary': { get: { summary: 'Open findings per project and severity, secrets to revoke, malicious packages', role: 'viewer' } },
  '/api/findings/groups': { get: { summary: 'Findings grouped by file (or package), tool or severity (by=file|tool|severity, required), with counts per severity; same filters as /api/findings; at most 200 groups, most severe first (1.1)', role: 'viewer' } },
  '/api/dashboard/health': { get: { summary: 'Overall health of the dashboard: level (good, warning, critical), score out of 100 and reasons ranked by weight (code, level, weight, params, to), from the published state, modules and feeds, open findings, last verdict of each active project and last successful backup. Counts and service, module or feed names only; indicative, never part of a verdict', role: 'viewer' } },
  '/api/dashboard/overview': { get: { summary: 'Dashboard figures: findings to fix by severity, projects by last verdict, scans over 24 hours, most exposed projects, latest scans', role: 'viewer' } },
  '/api/findings/trend': { get: { summary: 'Open findings per project at the end of each day over days=7..90 (default 30): all severities but info, and critical or high (1.1)', role: 'viewer' } },
  '/api/findings/{id}': { get: { summary: 'Finding detail (masked snippet, scans where it appears); never a secret value', role: 'viewer' } },
  '/api/findings/{id}/fix-prompt': { get: { summary: 'Fix prompt of a finding (1.4.14), to paste into a coding agent; written without AI, nothing is sent: { text, included, total }; ?locale=fr|en; repository data delimited by a random tag, secrets masked, no message or excerpt for a secret; 403 E_AI_OPT_OUT for a project marked no data sent to AI; audited', role: 'viewer' } },
  '/api/findings/{id}/status': { post: { summary: 'Triage a finding. accepted (reason and end date) files an exception request for admin approval and answers 202 with exception_request; false-positive refused 403 E_TRIAGE_NOT_ALLOWED to non-human accounts and commit authors; 409 E_MALICIOUS for a malicious package', role: 'operator', body: 'FindingStatus' } },
  '/api/findings/{id}/secret': { post: { summary: 'Secret follow-up (to-revoke, revoked, false-positive) with date and author', role: 'operator', body: 'SecretState' } },
  '/api/findings/{id}/ai': { get: { summary: 'Origin of an AI module finding (contract 32): confirmed or not (out of the verdict until confirmed), model and digest', role: 'viewer' } },
  '/api/findings/{id}/ai-confirm': { post: { summary: 'A person confirms an AI module finding; it then counts in the verdict (human accounts only, audited)', role: 'operator' } },
  '/api/findings/{id}/group': { get: { summary: 'Group of correlated findings (F16): tools, confirmations (distinct tools), member findings; null without correlation. /api/findings also accepts epss_min, kev and grouped (0.5)', role: 'viewer' } },
  '/api/findings/{id}/threat': { get: { summary: 'Real-world threat of a vulnerability finding (1.3.1, W2, W4, W7, W14): exploit maturity (0 none known, 1 public proof of concept, 2 weaponized exploit, 3 exploited in the wild; null when no source knows the vulnerability), exploited flag (CISA KEV, ENISA KEV, SSVC active), threat index 0–100 with its factors (maturity, EPSS, SSVC automatable and total impact, critical path), per identifier the data of each watch source (CVE record with CVSS, CWE and CISA SSVC, EUVD, Exploit-DB, Metasploit and Nuclei metadata, EPSS, KEV; 1.3.3: CERT-FR, NVD; 1.3.4: vendor CSAF advisories {refs, count, publishers}) and the import date of each source; 1.3.4 (W6): vendor_statements, the "not affected" statements (vendor VEX in CSAF advisories) matching the package and version of the finding (CVE, purl type when known, name, version without epoch), each with its publisher, document, address, justification and whether an exception request or exception already covers it (information only); vendor_truncated when more than 20 match (the most recent are listed)', role: 'viewer' } },
  '/api/findings/{id}/vendor-vex': { post: { summary: 'Exception request from a vendor "not affected" statement (1.3.4, W6) {vuln_id, url} listed in vendor_statements (vendor_truncated: only the 20 most recent are listed, any statement can still be requested) → 201 with the request (target vuln + package of the finding, requested_via tool-import, VEX status not_affected, 90 days); a request only, approved by an administrator (F5, J15), never by the author of the analysed commit; never against a lock (409 E_LOCKED); 404 when no statement matches, which is always the case for a malicious package (H4); 409 E_EXISTS when a pending request or an exception already covers it', role: 'operator', status: 201 } },
  '/api/findings/{id}/advisories': { get: { summary: 'Advisory history of a finding (1.3.0, W15): changes of its advisories (rule id, vulnerability ids and their aliases) published by the OSV database (new, modified, withdrawn, removed), newest first, at most 50 (truncated flag); withdrawn is set when the rule id is an advisory withdrawn by its source, which the quality gate no longer counts', role: 'viewer' } },
  '/api/findings/{id}/paths': { get: { summary: 'Introduction paths of a dependency finding (1.1.x): from a direct dependency of the application down to the vulnerable component, read from the dependency graph of the latest SBOM (sbom_edges, migration 028); state ok, no-package, no-sbom, not-in-sbom or no-graph (SBOM without graph: direct flag only); at most 8 shortest paths, flagged truncated', role: 'viewer' } },
  '/api/findings/{id}/group-status': { post: { summary: 'Triage every finding of a correlated group (one audit line per finding; accepted files one exception request per finding, 202 { requested }; same refusals as single triage)', role: 'operator', body: 'FindingStatus' } },
  '/api/intel/status': { get: { summary: 'EPSS and KEV import state (H3): CVE count, import date, published database date', role: 'viewer' } },
  '/api/severity-maps': {
    get: { summary: 'Severity normalization per module, with origin value', role: 'viewer' },
    patch: { summary: 'Change a normalized severity, or reset it to its origin value (severity null)', role: 'admin', body: 'SeverityMapUpdate' },
  },
  '/api/scans/{id}/agent-inventory': { get: { summary: 'Agent workflow inventory of a scan (K7, Agentic Radar): frameworks, agents, tools, MCP servers; null without one', role: 'viewer' } },
  '/api/scans/{id}/sbom': { get: { summary: 'SBOM components of a scan (contract 14): filters q, ecosystem, license, direct, signals=true (1.3.5, W9: components flagged by their registry only); sort name, ecosystem, version, license, direct; paginated (page, per_page ≤ 200); facets, coverage and Dependency-Track link; each component carries its registry signals (yanked, deprecated, publisher_changed, provenance_lost, archived, quarantined with short text details, or null) and flagged counts the flagged components of the scan', role: 'viewer' } },
  '/api/scans/{id}/sbom/export': { get: { summary: 'SBOM of a scan as a CycloneDX 1.6 JSON file, rebuilt from the stored components; audited', role: 'viewer' } },
  // 0.5 (B) : recherche transverse (F3), politique de licences (F8).
  '/api/components': { get: { summary: 'Cross-project component search (F3) in the latest SBOM of each visible project: purl, name, ecosystem, version, version_from/version_to, vuln (aliases included); grouped by project, cursor pagination', role: 'viewer' } },
  '/api/components/export.csv': { get: { summary: 'Same search as /api/components, whole result as CSV (formulas neutralized)', role: 'viewer' } },
  '/api/components/exposures': { get: { summary: 'Projects newly affected by a re-correlation after a database update; a line expires after 48 h (7 days if malicious), once a newer scan of the project has finished, or once none of its findings is still open', role: 'viewer' } },
  '/api/licenses/policy': {
    get: { summary: 'License policy (F8): automatic defaults, global decisions, decisions of a project (query project_id)', role: 'viewer' },
    put: { summary: 'Set a license decision (allowed, review, denied), global or per project; audited with the previous value', role: 'admin' },
  },
  '/api/licenses/policy/{id}': { delete: { summary: 'Remove a license decision (back to the global or default decision); audited', role: 'admin' } },
  '/api/licenses/evaluate': { post: { summary: 'Evaluate an SPDX expression against the policy (OR = best, AND = worst, WITH = base license)', role: 'viewer' } },
  '/api/licenses/scans/{id}': { get: { summary: 'License decision of each SBOM component of a scan, with counts', role: 'viewer' } },
  // 0.8, chantier D : déploiement après verdict favorable (J9, J11–J13, J16).
  '/api/deploy/projects/{id}/targets': {
    get: { summary: 'Deployment targets of a project (J11 CD trigger, J12 GitOps PR, J13 registry promotion); credentials never returned', role: 'viewer' },
    post: { summary: 'Declare a deployment target (config validated per kind; registry promotion on releases only; 409 on duplicate kind and environment); audited', role: 'admin', status: 201 },
  },
  '/api/deploy/projects/{id}/proposals': { get: { summary: 'Proposed CD targets (J11): manual workflows of the repository that declare scanoria_* inputs', role: 'admin' } },
  '/api/deploy/projects/{id}/chain': { get: { summary: 'Autonomous chain of a project (J16): pull requests and auto-merge result, releases with verdict, report, attestations and deployments (refusals explained)', role: 'viewer' } },
  '/api/deploy/targets/{id}': {
    patch: { summary: 'Enable, disable or reconfigure a target; auto_merge (forge native auto-merge, GitOps only) recorded with its author; audited', role: 'admin' },
    delete: { summary: 'Remove a deployment target; audited', role: 'admin', status: 204 },
  },
  '/api/deploy/scans/{id}': { get: { summary: 'Deployments and attestations of a scan (never the signatures inline)', role: 'viewer' } },
  '/api/deploy/attestations/{id}': { get: { summary: 'Signed DSSE envelope (in-toto Statement v1, Scanoria release verdict predicate) as application/vnd.dsse.envelope.v1+json', role: 'viewer' } },
  // 0.9, chantier E : assistant « Demander à Scanoria » (I21), lecture seule.
  '/api/assistant': { get: { summary: 'Whether the assistant is available (AI connector enabled); the panel is hidden otherwise', role: 'viewer' } },
  '/api/assistant/conversations': {
    get: { summary: 'Own conversations only (never another user\'s), most recent first; deleted after the retention period (30 days by default)', role: 'viewer' },
    post: { summary: 'Start a conversation on a page context (global, docs, project, scan or finding) with a first question; context limited to the user\'s rights; 409 ai-opt-out or archived; 503 without connector', role: 'viewer', status: 202 },
  },
  '/api/assistant/conversations/{id}': {
    get: { summary: 'Own conversation: messages, validated citations (console links only), AI mark, vote and pending answer', role: 'viewer' },
    delete: { summary: 'Delete an own conversation and forget its AI tasks', role: 'viewer', status: 204 },
  },
  '/api/assistant/conversations/{id}/messages': { post: { summary: 'Ask a follow-up question (409 pending while an answer is running); context rebuilt with the user\'s current rights', role: 'viewer', status: 202 } },
  '/api/assistant/conversations/{id}/retry': { post: { summary: 'Ask again the last unanswered question (409 nothing-to-retry)', role: 'viewer', status: 202 } },
  '/api/assistant/conversations/{id}/cancel': { post: { summary: 'Stop the running answer', role: 'viewer' } },
  '/api/assistant/conversations/{id}/stream': { get: { summary: 'Server-sent events of the pending answer: state, partial (visible text, reasoning hidden), done (validated message) or failed', role: 'viewer' } },
  '/api/assistant/messages/{id}/feedback': { post: { summary: 'Thumbs up or down on an own assistant answer (I24)', role: 'viewer' } },
  '/api/assistant/docs': { get: { summary: 'Embedded documentation files indexed for the assistant', role: 'viewer' } },
  '/api/assistant/docs/{file}': { get: { summary: 'Sections of an embedded documentation file, as plain text', role: 'viewer' } },
}

const HELPER_BODIES = [
  'set-hostname', 'set-admin-networks', 'issue-certificate', 'import-certificate', 'check-update',
  'apply-update', 'rollback-update', 'set-update-policy', 'run-selftest', 'refresh-catalog', 'check-dns',
  'refresh-feeds', 'set-module-update-policy',
]

const PLAN_PROPERTIES = {
  modules: {
    type: 'array', minItems: 1, maxItems: 32,
    items: {
      type: 'object', additionalProperties: false, required: ['id'],
      properties: {
        id: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{1,40}$' },
        version: { type: 'string', description: 'Latest version of the index by default' },
        options: { type: 'object', description: 'Validated against the module options schema; defaults fill the rest' },
      },
    },
  },
  pack: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{1,40}$' },
}

export default defineEventHandler(async () => {
  const version = await getRunningVersion(getConfig().versionFile)
  const paths: Record<string, Record<string, unknown>> = {}
  for (const [path, ops] of Object.entries(OPS)) {
    paths[path] = {}
    for (const [method, op] of Object.entries(ops)) {
      const params = [...path.matchAll(/\{([a-z]+)\}/g)].map(m => ({ name: m[1], in: 'path', required: true, schema: { type: 'string' } }))
      paths[path]![method] = {
        'summary': op.summary,
        'x-scanoria-role': op.role,
        ...(params.length ? { parameters: params } : {}),
        ...(op.role === 'public' ? { security: [] } : {}),
        ...(op.token ? { security: [{ session: [] }, { apiToken: [] }] } : {}),
        ...(op.body
          ? {
              requestBody: {
                required: true,
                content: {
                  'application/json': {
                    schema: HELPER_BODIES.includes(op.body)
                      ? { description: `params of /usr/share/scanoria/requests/${op.body}.schema.json` }
                      : { $ref: `#/components/schemas/${op.body}` },
                  },
                },
              },
            }
          : {}),
        'responses': {
          [String(op.status ?? 200)]: { description: 'Success' },
          default: { description: 'Error', content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } },
        },
      }
    }
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'Scanoria console API',
      version,
      license: { name: 'AGPL-3.0-or-later', identifier: 'AGPL-3.0-or-later' },
      description: 'Session cookie authentication. Every non-GET request needs the X-CSRF-Token header returned by GET /api/auth/session. Roles: viewer < operator < admin.',
    },
    security: [{ session: [] }],
    paths,
    components: {
      securitySchemes: {
        session: { type: 'apiKey', in: 'cookie', name: '__Host-scanoria_session' },
        apiToken: { type: 'http', scheme: 'bearer', description: 'Project API token scn_…, or since 0.8 (J4) a CI OIDC token (GitHub Actions, Forgejo Actions, GitLab id_tokens; audience scanoria) bound to the project by repository and ref. CI routes only: queue a scan, read a verdict, upload results, request an exception. Always a non-human identity' },
      },
      schemas: {
        AiConnector: {
          type: 'object', additionalProperties: false, required: ['url', 'confirmed'],
          properties: {
            url: { type: 'string', maxLength: 300, pattern: '^https?://' },
            allow_insecure: { type: 'boolean' },
            token: { type: ['string', 'null'], maxLength: 4096 },
            ca_pem: { type: ['string', 'null'], maxLength: 16384 },
            skip_tls_verify: { type: 'boolean', description: 'https only, not with ca_pem: accept the server certificate without verifying it (self-signed). Default: verified' },
            confirmed: { const: true },
          },
        },
        AiModels: {
          type: 'object', additionalProperties: false, required: ['models'],
          properties: { models: { type: 'object', description: 'Keys: default, embedding, or a text generation task kind', additionalProperties: { type: ['string', 'null'], maxLength: 200 } } },
        },
        AiExplain: {
          type: 'object', additionalProperties: false, required: ['kind', 'subject_id'],
          properties: {
            kind: { enum: ['explain-finding', 'explain-verdict', 'triage-finding', 'refute-finding', 'prove-finding', 'summarize-scan', 'classify-secret', 'diagnose-scan', 'translate-rule'] },
            subject_id: { type: 'string', maxLength: 400, description: 'Finding or scan UUID; tool:version:rule key for translate-rule' },
            locale: { enum: ['fr', 'en'] },
          },
        },
        AiFeedback: {
          type: 'object', additionalProperties: false, required: ['task_id', 'vote'],
          properties: { task_id: { type: 'string', format: 'uuid' }, vote: { enum: [1, -1] }, correction: { type: ['string', 'null'], minLength: 1, maxLength: 4000 } },
        },
        AiApplianceDiagnosis: {
          type: 'object', additionalProperties: false, required: ['subject_id'],
          properties: {
            subject_id: { type: 'string', maxLength: 200, description: 'alert:update-rollback | alert:tls-expiry | alert:service:<name> | alert:disk:<mount> | selftest:last | update:<n> | install:<module>' },
            locale: { enum: ['fr', 'en'] },
          },
        },
        AiDiagnosisApply: {
          type: 'object', additionalProperties: false, required: ['scan_id', 'module', 'proposed_s'],
          properties: { scan_id: { type: 'string', format: 'uuid' }, module: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{1,40}$' }, proposed_s: { type: 'integer', minimum: 60, maximum: 86400 } },
        },
        Error: {
          type: 'object',
          properties: {
            statusCode: { type: 'integer' },
            statusMessage: { type: 'string' },
            data: { type: 'object', properties: { code: { type: 'string' } }, required: ['code'] },
          },
        },
        Login: {
          type: 'object', additionalProperties: false, required: ['username', 'password'],
          properties: { username: { type: 'string', maxLength: 64 }, password: { type: 'string', maxLength: 1024 } },
        },
        ChangePassword: {
          type: 'object', additionalProperties: false, required: ['current_password', 'new_password'],
          properties: { current_password: { type: 'string' }, new_password: { type: 'string', minLength: 12, maxLength: 1024 } },
        },
        AccountUpdate: {
          type: 'object', additionalProperties: false,
          properties: { locale: { enum: ['fr', 'en'] }, display_name: { type: ['string', 'null'], maxLength: 128 } },
        },
        UserCreate: {
          type: 'object', additionalProperties: false, required: ['username', 'role', 'password'],
          properties: {
            username: { type: 'string', pattern: '^[a-z0-9][a-z0-9._-]{0,63}$' },
            display_name: { type: ['string', 'null'], maxLength: 128 },
            email: { type: ['string', 'null'], maxLength: 254 },
            role: { enum: ['viewer', 'operator', 'admin'] },
            locale: { enum: ['fr', 'en'] },
            password: { type: 'string', minLength: 12, maxLength: 1024 },
          },
        },
        UserUpdate: {
          type: 'object', additionalProperties: false,
          properties: {
            display_name: { type: ['string', 'null'] }, email: { type: ['string', 'null'] },
            role: { enum: ['viewer', 'operator', 'admin'] }, locale: { enum: ['fr', 'en'] }, is_active: { type: 'boolean' },
          },
        },
        CatalogPlan: {
          type: 'object', additionalProperties: false, description: 'Exactly one of modules or pack',
          properties: PLAN_PROPERTIES,
        },
        CatalogInstall: {
          type: 'object', additionalProperties: false, description: 'Exactly one of modules or pack',
          properties: {
            ...PLAN_PROPERTIES,
            accept_licenses: { type: 'array', maxItems: 32, items: { type: 'string' }, description: 'Modules whose license restrictions are explicitly accepted' },
          },
        },
        ScanCreate: {
          type: 'object', additionalProperties: false, required: ['project_id'],
          properties: {
            project_id: { type: 'string', format: 'uuid' },
            ref: { type: 'string', maxLength: 255, description: 'Default branch of the project when absent' },
            profile: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{0,62}$', description: 'Project profile when absent' },
          },
        },
        ModuleState: { type: 'object', additionalProperties: false, required: ['enabled'], properties: { enabled: { type: 'boolean' } } },
        ModuleUpdate: { type: 'object', additionalProperties: false, properties: { version: { type: 'string' } } },
        ModuleUninstall: { type: 'object', additionalProperties: false, required: ['keep_data'], properties: { keep_data: { type: 'boolean' } } },
        ModuleBackup: { type: 'object', additionalProperties: false, properties: {} },
        ModuleRestore: { type: 'object', additionalProperties: false, required: ['backup'], properties: { backup: { type: 'string', pattern: '^[0-9]{8}T[0-9]{6}Z(-[0-9])?$' } } },
        AdminPasswordReveal: { type: 'object', additionalProperties: false, required: ['request_id'], properties: { request_id: { type: 'string', format: 'uuid' } } },
        GateCreate: {
          type: 'object', additionalProperties: false, required: ['slug'],
          properties: { slug: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{0,62}$' }, copy_from: { type: 'string', format: 'uuid' } },
        },
        GateUpdate: {
          type: 'object', additionalProperties: false, required: ['rules'],
          properties: {
            rules: {
              type: 'object', additionalProperties: false,
              properties: {
                new_code_only: { type: 'boolean' },
                max_secrets: { type: 'integer', minimum: 0 },
                vuln_block_from: { enum: ['critical', 'high', 'medium', 'low', 'info', null] },
                sast_block_from: { enum: ['critical', 'high', 'medium', 'low', 'info', null] },
                iac_block_from: { enum: ['critical', 'high', 'medium', 'low', 'info', null] },
                block_malicious: { const: true },
                inconclusive_blocks: { const: true },
              },
            },
            ai_task_id: { type: 'string', format: 'uuid', description: 'I19: the rules come from this AI suggestion; the audit records « proposed by AI »' },
          },
        },
        GateAssign: { type: 'object', additionalProperties: false, required: ['project_id'], properties: { project_id: { type: 'string', format: 'uuid' } } },
        TokenCreate: {
          type: 'object', additionalProperties: false, required: ['name'],
          properties: { name: { type: 'string', minLength: 1, maxLength: 100 }, expires_in_days: { type: ['integer', 'null'], minimum: 1, maximum: 3650 } },
        },
        ProjectScanCreate: {
          type: 'object', additionalProperties: false, required: ['ref'],
          properties: { ref: { type: 'string', minLength: 1, maxLength: 255 }, profile: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{0,62}$' } },
        },
        BadgeUpdate: { type: 'object', additionalProperties: false, required: ['enabled'], properties: { enabled: { type: 'boolean' } } },
        PasswordReset: {
          type: 'object', additionalProperties: false, required: ['password'],
          properties: { password: { type: 'string', minLength: 12, maxLength: 1024 }, must_change_password: { type: 'boolean' } },
        },
        ...projectSchemas(),
        ...vigilanceSchemas(),
        ...profileSchemas(),
        ...rulesetSchemas(),
        ...triageSchemas(),
        ...ciSchemas(),
        ...releaseSchemas(),
        ...gateVexSchemas(),
        ...runnerSchemas(),
        ...remediationSchemas(),
        ...ticketSchemas(),
        ...dastSchemas(),
        ...privateCatalogSchemas(),
        ...ssoSchemas(),
        ...dtrackSchemas(),
        ...surfaceSchemas(),
        ...backupSchemas(),
        FindingStatus: {
          type: 'object', additionalProperties: false, required: ['status'],
          properties: {
            status: { enum: ['new', 'confirmed', 'false-positive', 'accepted'] },
            reason: { type: 'string', maxLength: 2000, description: 'Required for false-positive and accepted' },
            until: { type: 'string', format: 'date', description: 'Required for accepted (end date of the requested exception), at most one year ahead' },
          },
        },
        SecretState: { type: 'object', additionalProperties: false, required: ['state'], properties: { state: { enum: ['to-revoke', 'revoked', 'false-positive'] } } },
        SeverityMapUpdate: {
          type: 'object', additionalProperties: false, required: ['module_id', 'native', 'severity'],
          properties: {
            module_id: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{1,40}$' },
            native: { type: 'string', maxLength: 64 },
            severity: { enum: ['critical', 'high', 'medium', 'low', 'info', null] },
          },
        },
      },
    },
  }
})
