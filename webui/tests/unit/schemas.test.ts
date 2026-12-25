// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Les contraintes zod de la console doivent correspondre exactement aux
// schémas JSON du contrat (src/rootfs/usr/share/scanoria/requests/) :
// mêmes expressions régulières, et mêmes verdicts sur des exemples valides
// et hostiles (validés aussi par ajv, JSON Schema 2020-12).

import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import Ajv2020 from 'ajv/dist/2020.js'
import { describe, expect, it } from 'vitest'
import {
  ADDRESS_RE, AI_URL_RE, CERT_PEM_RE, CIDR_RE, FQDN_RE, KEY_PEM_RE, MODULE_ID_RE, MODULE_VERSION_RE, REQUEST_TYPES, RESULT_CODES, TIMESTAMP_RE,
  USERNAME_RE, UUID_V4_RE, VERSION_RE, WINDOW_START_RE, envelopeSchema, resultSchema, type RequestType,
} from '#shared/schemas'

const CONTRACT_DIR = fileURLToPath(new URL('../../../src/rootfs/usr/share/scanoria/requests/', import.meta.url))
const loadSchema = (name: string) => JSON.parse(readFileSync(`${CONTRACT_DIR}${name}.schema.json`, 'utf8'))
/**
 * Les schémas des demandes de la 0.2 sont livrés par les chantiers C (modules)
 * et D (DNS). Tant qu'un schéma n'est pas fusionné, son type est absent du
 * contrat : la comparaison porte alors sur les types déjà livrés.
 */
const hasContract = (name: string) => existsSync(`${CONTRACT_DIR}${name}.schema.json`)

const ajv = new Ajv2020({ strict: false, allErrors: true })
const validators = new Map<string, ReturnType<typeof ajv.compile>>()
function contractValidator(name: string) {
  if (!validators.has(name)) validators.set(name, ajv.compile(loadSchema(name)))
  return validators.get(name)!
}

const ID = '3f1c2a9e-7b4d-4e2a-9c1f-0a1b2c3d4e5f'
const envelope = (type: RequestType, params: unknown, extra: Record<string, unknown> = {}) => ({
  version: 1,
  id: ID,
  type,
  created_at: '2026-11-23T08:00:00Z',
  requested_by: { user_id: 1, username: 'admin', address: '192.0.2.10' },
  params,
  ...extra,
})

const CERT = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'
// En-tête de clé factice construit à l'exécution : rien qui ressemble à une
// clé privée n'apparaît en clair dans le dépôt (gitleaks, check-repo).
const PK = ['PRIVATE', 'KEY'].join(' ')
const KEY = `-----BEGIN ${PK}-----\nMIIE\n-----END ${PK}-----\n`
// Clé publique Ed25519 et empreinte factices (aucune valeur réelle, faible entropie).
const PUB = `${'A'.repeat(43)}=`
const FPR = 'ab'.repeat(32)

const CASES: Record<RequestType, { valid: unknown[], invalid: unknown[] }> = {
  'set-hostname': {
    valid: [{ fqdn: 'analyse.exemple.test' }, { fqdn: 'a-1.b.test' }],
    invalid: [
      { fqdn: 'localhost' }, { fqdn: 'Analyse.Exemple.Test' }, { fqdn: '*.exemple.test' },
      { fqdn: 'a.exemple.test;reboot' }, { fqdn: '-a.exemple.test' }, { fqdn: 'exemple.test.' },
      { fqdn: 'a.exemple.test', extra: 1 }, {}, { fqdn: 'x'.repeat(250) + '.test' }, { fqdn: 'a.123' },
    ],
  },
  'set-admin-networks': {
    valid: [
      { networks: ['192.0.2.0/24'] },
      { networks: ['192.0.2.0/24', '2001:db8::/32'], allow_self_lockout: true },
    ],
    invalid: [
      { networks: [] }, { networks: ['192.0.2.0'] }, { networks: ['192.0.2.0/33'] },
      { networks: ['256.0.0.0/8'] }, { networks: ['192.0.2.0/24', '192.0.2.0/24'] },
      { networks: ['192.0.2.0/24; flush ruleset'] }, { networks: ['2001:DB8::/32'] },
      { networks: Array.from({ length: 65 }, (_, i) => `10.0.${i}.0/24`) },
      { networks: ['192.0.2.0/24'], allow_self_lockout: 'yes' },
    ],
  },
  'issue-certificate': {
    valid: [{}, { force: true }],
    invalid: [{ force: 'true' }, { force: true, other: 1 }],
  },
  'import-certificate': {
    valid: [{ cert_pem: CERT, key_pem: KEY }, { cert_pem: CERT, key_pem: KEY.replace('PRIVATE', 'EC PRIVATE').replace('PRIVATE KEY-----\n', 'PRIVATE KEY-----\n'), chain_pem: CERT }],
    invalid: [
      { cert_pem: CERT }, { cert_pem: 'garbage', key_pem: KEY },
      { cert_pem: CERT, key_pem: '-----BEGIN ENCRYPTED PRIVATE KEY-----\nX\n' },
      { cert_pem: CERT, key_pem: KEY, chain_pem: 'x' },
      { cert_pem: CERT + 'A'.repeat(16384), key_pem: KEY },
    ],
  },
  'check-update': {
    valid: [{}, { channel: 'stable' }, { channel: 'prerelease' }],
    invalid: [{ channel: 'beta' }, { channel: 'stable', x: 1 }],
  },
  'apply-update': {
    valid: [{ source: 'github', version: '0.2.0' }, { source: 'upload', upload_id: ID }],
    invalid: [
      { source: 'github', version: '0.2.0-rc1' }, { source: 'github', version: '01.2.0' },
      { source: 'github', upload_id: ID }, { source: 'upload', upload_id: '../../etc' },
      { source: 'ftp', version: '0.2.0' }, { source: 'github', version: '0.2.0', upload_id: ID }, {},
    ],
  },
  'rollback-update': {
    valid: [{ expected_current: '0.2.0', expected_target: '0.1.0' }],
    invalid: [{ expected_current: '0.2.0' }, { expected_current: 'v0.2.0', expected_target: '0.1.0' }],
  },
  'set-update-policy': {
    valid: [
      { channel: 'stable', auto_check: true, auto_apply: false, maintenance_window: null },
      { channel: 'prerelease', auto_check: true, auto_apply: true, maintenance_window: { days: ['sat', 'sun'], start: '03:00', duration_minutes: 120 } },
    ],
    invalid: [
      { channel: 'stable', auto_check: true, auto_apply: true, maintenance_window: null },
      { channel: 'stable', auto_check: true, auto_apply: false, maintenance_window: { days: [], start: '03:00', duration_minutes: 120 } },
      { channel: 'stable', auto_check: true, auto_apply: false, maintenance_window: { days: ['sun', 'sun'], start: '03:00', duration_minutes: 120 } },
      { channel: 'stable', auto_check: true, auto_apply: false, maintenance_window: { days: ['sun'], start: '24:00', duration_minutes: 120 } },
      { channel: 'stable', auto_check: true, auto_apply: false, maintenance_window: { days: ['sun'], start: '03:00', duration_minutes: 10 } },
      { channel: 'stable', auto_check: true, auto_apply: false },
    ],
  },
  'run-selftest': {
    valid: [{}, { quick: true }],
    invalid: [{ quick: 1 }, { full: true }],
  },
  'check-dns': {
    valid: [{}],
    invalid: [{ force: true }, { fqdn: 'analyse.exemple.test' }],
  },
  'set-module-update-policy': {
    valid: [
      { auto: 'scanners', window: null, frozen: [] },
      { auto: 'all', window: { days: ['sat'], start: '02:30', duration_minutes: 60 }, frozen: ['trivy', 'sonarqube'] },
      { auto: 'off', window: null, frozen: ['gitleaks'] },
    ],
    invalid: [
      {}, { auto: 'always', window: null, frozen: [] }, { auto: 'off', frozen: [] },
      { auto: 'off', window: null, frozen: ['trivy', 'trivy'] }, { auto: 'off', window: null, frozen: ['../x'] },
      { auto: 'off', window: { days: [], start: '02:30', duration_minutes: 60 }, frozen: [] },
      { auto: 'off', window: null, frozen: [], extra: true },
    ],
  },
  'refresh-catalog': {
    valid: [{}],
    invalid: [{ force: true }],
  },
  'refresh-feeds': {
    valid: [{}, { ids: ['trivy-db'] }, { ids: ['osv-db', 'trivy-db'] }, { delta: true }, { ids: ['osv-db'], delta: false }],
    invalid: [{ ids: [] }, { ids: ['../x'] }, { ids: ['osv-db', 'osv-db'] }, { force: true }, { delta: 'yes' }],
  },
  'package-dates': {
    valid: [{ purls: ['pkg:npm/minimist@1.2.5'] }, { purls: ['pkg:npm/%40scope/nom@1.0.0', 'pkg:pypi/requests@2.31.0'] }, { purls: ['pkg:npm/x@1'], signals: true }],
    invalid: [{}, { purls: [] }, { purls: ['npm/minimist@1.2.5'] }, { purls: ['pkg:npm/a b@1'] }, { purls: ['pkg:npm/x@1', 'pkg:npm/x@1'] }, { purls: ['pkg:npm/x@1'], force: true }, { purls: ['pkg:npm/x@1'], signals: 'yes' }],
  },
  'upstream-releases': {
    valid: [{ repos: ['exemple/outil'] }, { repos: ['exemple-org/outil.js', 'a/b_c-d.e'] }],
    invalid: [{}, { repos: [] }, { repos: ['exemple/..'] }, { repos: ['exemple/.'] }, { repos: ['https://github.com/exemple/x'] },
      { repos: ['exemple/a b'] }, { repos: ['-exemple/x'] }, { repos: ['exemple/x', 'exemple/x'] }, { repos: ['exemple/x'], host: 'exemple.test' }],
  },
  'install-modules': {
    valid: [
      { modules: [{ id: 'gitleaks', version: '8.30.1', options: {} }], accept_licenses: [] },
      { modules: [{ id: 'semgrep', version: '1.0.0', options: { level: 'high' } }], accept_licenses: ['semgrep'] },
    ],
    invalid: [
      { modules: [], accept_licenses: [] },
      { modules: [{ id: '../etc', version: '1', options: {} }], accept_licenses: [] },
      { modules: [{ id: 'gitleaks', version: '8/../x', options: {} }], accept_licenses: [] },
      { modules: [{ id: 'gitleaks', version: '1', options: {}, image: 'x' }], accept_licenses: [] },
      { modules: [{ id: 'gitleaks', version: '1', options: {} }] },
      { modules: [{ id: 'gitleaks', version: '1', options: {} }], accept_licenses: ['a1', 'a1'] },
    ],
  },
  'uninstall-module': {
    valid: [{ id: 'gitleaks', keep_data: true }],
    invalid: [{ id: 'gitleaks' }, { id: 'gitleaks', keep_data: 'no' }, { id: 'Git', keep_data: false }],
  },
  'set-module-state': {
    valid: [{ id: 'trivy-db', enabled: false }],
    invalid: [{ id: 'trivy' }, { id: 'trivy', enabled: 1 }],
  },
  'update-module': {
    valid: [{ id: 'gitleaks', version: '8.30.1' }],
    invalid: [{ id: 'gitleaks' }, { id: 'gitleaks', version: '' }, { id: 'gitleaks', version: '1', x: 1 }],
  },
  'set-ai-endpoint': {
    valid: [
      { enabled: false },
      { enabled: true, url: 'https://ollama.exemple.test:11434' },
      { enabled: true, url: 'http://192.0.2.10:11434', allow_insecure: true },
      { enabled: true, url: 'https://[2001:db8::10]:11434/', token: true },
      { enabled: true, url: 'https://ollama.exemple.test:11434', skip_tls_verify: true },
    ],
    invalid: [
      { enabled: true },
      { enabled: false, url: 'https://ollama.exemple.test' },
      { enabled: true, url: 'ftp://ollama.exemple.test' },
      { enabled: true, url: 'https://user@ollama.exemple.test' },
      { enabled: true, url: 'https://ollama.exemple.test/api' },
      { enabled: true, url: 'https://ollama.exemple.test', ca_pem: 'not a certificate' },
      { enabled: true, url: 'https://ollama.exemple.test', model: 'x' },
      { enabled: false, skip_tls_verify: true },
      { enabled: true, url: 'https://ollama.exemple.test', skip_tls_verify: 'yes' },
      { enabled: true, url: 'http://192.0.2.10:11434', allow_insecure: true, skip_tls_verify: true },
      { enabled: true, url: 'https://ollama.exemple.test', skip_tls_verify: true, ca_pem: `-----BEGIN CERTIFICATE-----\n${'Q'.repeat(80)}\n` },
    ],
  },
  'backup-module': {
    valid: [{ id: 'sonarqube' }],
    invalid: [{}, { id: '../x' }, { id: 'sonarqube', stop: true }],
  },
  'restore-module': {
    valid: [{ id: 'sonarqube', backup: '20261123T020000Z' }, { id: 'sonarqube', backup: '20261123T020000Z-1' }],
    invalid: [{ id: 'sonarqube' }, { id: 'sonarqube', backup: '../20261123T020000Z' }, { id: 'sonarqube', backup: '20261123T020000Z-12' }, { id: 'sonarqube', backup: '20261123T020000Z', force: true }],
  },
  'reset-service-admin': {
    valid: [{ id: 'sonarqube' }],
    invalid: [{}, { id: 'Sonar' }, { id: '../sonarqube' }, { id: 'sonarqube', password: 'x' }],
  },
  'export-bundle': {
    valid: [
      { modules: ['gitleaks'] }, { modules: ['gitleaks', 'osv-scanner'], dry_run: true, keep: 3 },
      { schedule: { enabled: true, every_days: 7, keep: 2, modules: ['gitleaks'] } },
      { schedule: { enabled: false, every_days: 1, keep: 1, modules: [] } }, { scheduled: true },
      // 1.3.6 (W19) : bases de veille seules, ou avec des modules.
      { modules: [], watch: true }, { modules: ['gitleaks'], watch: false, dry_run: true },
      { schedule: { enabled: true, every_days: 7, keep: 2, modules: [], watch: true } },
    ],
    invalid: [
      {}, { modules: [] }, { modules: [], watch: false }, { modules: ['gitleaks'], watch: 'yes' }, { modules: ['../x'] }, { modules: ['gitleaks', 'gitleaks'] }, { modules: ['gitleaks'], keep: 0 },
      { modules: ['gitleaks'], scheduled: true }, { scheduled: false },
      { schedule: { enabled: true, every_days: 0, keep: 2, modules: [] } },
      { schedule: { enabled: true, every_days: 7, keep: 2, modules: [], last_run_at: null } },
    ],
  },
  'import-bundle': {
    valid: [{ upload_id: ID }],
    invalid: [{}, { upload_id: '../x' }, { upload_id: ID, path: '/tmp/x' }],
  },
  'set-mirror': {
    valid: [
      { enabled: true, url: 'https://mirror.analyse.exemple.test', fingerprint: FPR },
      { enabled: true, url: 'https://192.0.2.20:8443/', fingerprint: FPR, ca_pem: CERT + 'x'.repeat(40) },
      { enabled: false },
    ],
    invalid: [
      { enabled: true, url: 'http://mirror.exemple.test', fingerprint: FPR },
      { enabled: true, url: 'https://mirror.exemple.test' }, { enabled: true, fingerprint: FPR },
      { enabled: true, url: 'https://mirror.exemple.test/x;y', fingerprint: FPR },
      { enabled: true, url: 'https://mirror.exemple.test', fingerprint: FPR.toUpperCase() },
      { enabled: false, url: 'https://mirror.exemple.test' }, {},
    ],
  },
  'trust-key': {
    valid: [{ action: 'add', public_key: PUB, fingerprint: FPR }, { action: 'remove', fingerprint: FPR }],
    invalid: [
      { action: 'add', public_key: PUB }, { action: 'add', public_key: 'A'.repeat(44), fingerprint: FPR },
      { action: 'remove', fingerprint: FPR, public_key: PUB }, { action: 'remove', fingerprint: '../x' }, { action: 'rotate', fingerprint: FPR },
    ],
  },
  'self-sbom': {
    valid: [{}],
    invalid: [{ subject: 'console' }, { ids: ['gitleaks'] }],
  },
  'run-canaries': {
    valid: [{}, { ids: ['gitleaks', 'osv-scanner'] }],
    invalid: [{ ids: [] }, { ids: ['../gitleaks'] }, { ids: ['Gitleaks'] }, { ids: 'gitleaks' }, { all: true }],
  },
  'start-trial': {
    valid: [
      { module: 'gitleaks', version: '8.30.1' },
      { module: 'gitleaks', version: '8.30.1', trial_id: '0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f', action: 'start' },
      { module: 'gitleaks', version: '8.30.1', trial_id: '0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f', action: 'abandon' },
    ],
    invalid: [
      {}, { module: 'gitleaks' }, { module: '../gitleaks', version: '8.30.1' }, { module: 'gitleaks', version: '8.30.1;rm' },
      { module: 'gitleaks', version: '8.30.1', action: 'adopt' }, { module: 'gitleaks', version: '8.30.1', trial_id: 'x' },
      { module: 'gitleaks', version: '8.30.1', image: 'ghcr.io/x@sha256:00' },
    ],
  },
  'prefetch-images': {
    valid: [{}, { pins: [{ module_id: 'gitleaks', version: '8.30.1', image_digest: `sha256:${'a'.repeat(64)}` }] }],
    invalid: [{ pins: [{ module_id: 'gitleaks', version: '8.30.1', image_digest: 'sha256:abc' }] }, { pins: [{ module_id: '../x', version: '1', image_digest: `sha256:${'a'.repeat(64)}` }] }, { image: 'docker.io/x' }],
  },
  'validate-ruleset': {
    valid: [
      { engine: 'opengrep', sha256: 'a'.repeat(64) },
      { engine: 'kics', sha256: 'b'.repeat(64), samples: [{ name: 'main.tf', content: 'resource "x" "y" {}' }] },
    ],
    invalid: [
      {}, { engine: 'bash', sha256: 'a'.repeat(64) }, { engine: 'opengrep', sha256: '../etc/passwd' },
      { engine: 'opengrep', sha256: 'a'.repeat(64), samples: [{ name: '../x.py', content: '' }] },
      { engine: 'opengrep', sha256: 'a'.repeat(64), samples: [{ name: 'x.py', content: 'x'.repeat(8193) }] },
      { engine: 'opengrep', sha256: 'a'.repeat(64), content: 'rules: []' },
    ],
  },
  'sign-attestation': {
    valid: [
      { scan_id: '0b7c2f0e-9a4d-4c1e-8f3a-2d5b6c7d8e9f', kind: 'attestation', sha256: 'c'.repeat(64), content_b64: 'e30=' },
    ],
    invalid: [
      {}, { scan_id: 'x', kind: 'attestation', sha256: 'c'.repeat(64), content_b64: 'e30=' },
      { scan_id: '0b7c2f0e-9a4d-4c1e-8f3a-2d5b6c7d8e9f', kind: 'release-report', sha256: 'c'.repeat(64), content_b64: 'e30=' },
      { scan_id: '0b7c2f0e-9a4d-4c1e-8f3a-2d5b6c7d8e9f', kind: 'attestation', sha256: 'c'.repeat(64), content_b64: 'e30=', key: 'x' },
      { scan_id: '0b7c2f0e-9a4d-4c1e-8f3a-2d5b6c7d8e9f', kind: 'attestation', sha256: 'c'.repeat(64), content_b64: '{"a":1}' },
      { scan_id: '0b7c2f0e-9a4d-4c1e-8f3a-2d5b6c7d8e9f', kind: 'attestation', sha256: 'c'.repeat(64), content_b64: 'A'.repeat(87_388) },
    ],
  },
  'sign-release-report': {
    valid: [
      { scan_id: ID, sha256: 'a'.repeat(64), kind: 'release-report', content_b64: 'eyJ9' },
      { scan_id: ID, sha256: 'b'.repeat(64), kind: 'release-report', content_b64: 'e30=' },
    ],
    invalid: [
      {}, { scan_id: ID, sha256: 'a'.repeat(64), kind: 'release-report' },
      { scan_id: ID, sha256: 'a'.repeat(64), kind: 'attestation', content_b64: 'e30=' },
      { scan_id: ID, sha256: 'A'.repeat(64), kind: 'release-report', content_b64: 'e30=' },
      { scan_id: '../x', sha256: 'a'.repeat(64), kind: 'release-report', content_b64: 'e30=' },
      { scan_id: ID, sha256: 'a'.repeat(64), kind: 'release-report', content_b64: 'e30=\n' },
      { scan_id: ID, sha256: 'a'.repeat(64), kind: 'release-report', content_b64: 'e30=', signature: 'x' },
    ],
  },
  'register-runner': {
    valid: [{ module_id: 'forgejo-runner', registration_id: ID }, { module_id: 'github-runner', registration_id: ID }],
    invalid: [
      {}, { module_id: 'forgejo-runner' }, { module_id: '../etc', registration_id: ID },
      { module_id: 'forgejo-runner', registration_id: '1 OR 1=1' },
      { module_id: 'forgejo-runner', registration_id: ID, token: 'x' },
    ],
  },
  'unregister-runner': {
    valid: [{ module_id: 'forgejo-runner', registration_id: ID }],
    invalid: [{}, { registration_id: ID }, { module_id: 'forgejo-runner', registration_id: ID, keep: true }],
  },
  'resolve-dast-target': {
    valid: [{ target_id: ID }, { target_id: ID, accept_change: true }],
    invalid: [
      {}, { target_id: '../x' }, { target_id: ID, accept_change: 'yes' },
      { target_id: ID, url: 'https://cible.exemple.test' }, { target_id: ID, addresses: ['192.0.2.10'] },
    ],
  },
  'check-dast-dns': {
    valid: [{ target_id: ID }],
    invalid: [{}, { target_id: '../x' }, { target_id: ID, host: 'cible.exemple.test' }],
  },
  'set-private-catalog': {
    valid: [{ catalog_id: ID }, { catalog_id: ID, upload_id: '0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0' }],
    invalid: [
      {}, { catalog_id: '1 OR 1=1' }, { catalog_id: ID, public_key: 'x' },
      { catalog_id: ID, upload_id: '../../etc' }, { catalog_id: ID, upload_id: '0f1e2d3c-4b5a-1968-8776-a5b4c3d2e1f0' },
    ],
  },
  // 1.0 (C) : identifiants seulement ; le helper relit les lignes et déchiffre lui-même.
  'run-backup': {
    valid: [{ run_id: ID }],
    invalid: [{}, { run_id: 'x' }, { run_id: ID, destination: '/etc' }, { trigger: 'manual' }],
  },
  'restore-backup': {
    valid: [{ run_id: ID, mode: 'verify' }, { run_id: ID, mode: 'restore', confirm: true }],
    invalid: [{ run_id: ID }, { run_id: ID, mode: 'drop' }, { run_id: ID, mode: 'restore', confirm: false }, { run_id: ID, mode: 'verify', key: 'x' }],
  },
  'test-backup-destination': {
    valid: [{ destination_id: ID }],
    invalid: [{}, { destination_id: '../x' }, { destination_id: ID, host: 'nas.exemple.test' }],
  },
  // 1.0 (B, contrat 56) : identifiant du module seul ; jamais de secret ni d'émetteur.
  'configure-service-sso': {
    valid: [{ module_id: 'dependency-track' }],
    invalid: [
      {}, { module_id: '../etc' }, { module_id: 'dependency-track', client_secret: 'x' },
      { module_id: 'dependency-track', issuer: 'https://idp.exemple.test' }, { module_id: 'A' },
    ],
  },
  'manage-dtrack': {
    valid: [{ action: 'sync' }, { action: 'cleanup', keep_versions: 20 }, { action: 'cleanup', keep_versions: 200 }],
    invalid: [
      {}, { action: 'drop' }, { action: 'cleanup', keep_versions: 0 }, { action: 'cleanup', keep_versions: 201 },
      { action: 'sync', keep_versions: '20' }, { action: 'cleanup', projects: ['scanoria-aaaaaaaaaaaa'] },
    ],
  },
}

describe('expressions régulières identiques au contrat', () => {
  it('reprend mot pour mot les motifs des schémas JSON', () => {
    const hostname = loadSchema('set-hostname')
    const networks = loadSchema('set-admin-networks')
    const importCert = loadSchema('import-certificate')
    const apply = loadSchema('apply-update')
    const policy = loadSchema('set-update-policy')
    expect(UUID_V4_RE.source).toBe(hostname.properties.id.pattern)
    expect(TIMESTAMP_RE.source).toBe(hostname.properties.created_at.pattern.replace('(\\.', '(\\.'))
    expect(USERNAME_RE.source).toBe(hostname.properties.requested_by.properties.username.pattern)
    expect(ADDRESS_RE.source).toBe(hostname.properties.requested_by.properties.address.pattern)
    expect(FQDN_RE.source).toBe(hostname.properties.params.properties.fqdn.pattern)
    expect(CIDR_RE.source.replace(/\\\//g, '/')).toBe(networks.properties.params.properties.networks.items.pattern)
    expect(CERT_PEM_RE.source).toBe(importCert.properties.params.properties.cert_pem.pattern)
    expect(KEY_PEM_RE.source).toBe(importCert.properties.params.properties.key_pem.pattern)
    expect(VERSION_RE.source).toBe(apply.properties.params.oneOf[0].properties.version.pattern)
    expect(WINDOW_START_RE.source).toBe(policy.properties.params.properties.maintenance_window.oneOf[1].properties.start.pattern)
  })

  it.runIf(hasContract('install-modules'))('reprend les motifs des demandes de modules', () => {
    const install = loadSchema('install-modules')
    const item = install.properties.params.properties.modules.items
    expect(MODULE_ID_RE.source).toBe(item.properties.id.pattern)
    expect(MODULE_VERSION_RE.source).toBe(item.properties.version.pattern)
  })

  it('reprend les motifs de set-ai-endpoint', () => {
    const ai = loadSchema('set-ai-endpoint')
    expect(AI_URL_RE.source.replace(/\\\//g, '/')).toBe(ai.properties.params.properties.url.pattern)
    expect(CERT_PEM_RE.source).toBe(ai.properties.params.properties.ca_pem.pattern)
  })

  it('reprend la liste fermée des types et des codes', () => {
    const result = loadSchema('result')
    const contractTypes: string[] = result.properties.type.oneOf[1].enum
    // Ordre identique ; un type absent du contrat n'a pas encore son schéma (chantier non fusionné).
    expect(REQUEST_TYPES.filter(t => contractTypes.includes(t))).toEqual(contractTypes)
    for (const t of REQUEST_TYPES.filter(t => !contractTypes.includes(t))) expect(hasContract(t), t).toBe(false)
    const contractCodes: string[] = result.properties.code.enum
    expect(RESULT_CODES.filter(c => contractCodes.includes(c))).toEqual(contractCodes)
    if (hasContract('install-modules')) expect([...RESULT_CODES]).toEqual(contractCodes)
  })
})

describe('zod et JSON Schema donnent le même verdict', () => {
  for (const type of REQUEST_TYPES) {
    const zodEnvelope = envelopeSchema(type)
    for (const params of CASES[type].valid) {
      it(`${type} accepte ${JSON.stringify(params).slice(0, 60)}`, () => {
        const doc = envelope(type, params)
        if (hasContract(type)) expect(contractValidator(type)(doc)).toBe(true)
        expect(zodEnvelope.safeParse(doc).success).toBe(true)
      })
    }
    for (const params of CASES[type].invalid) {
      it(`${type} refuse ${JSON.stringify(params).slice(0, 60)}`, () => {
        const doc = envelope(type, params)
        if (hasContract(type)) expect(contractValidator(type)(doc)).toBe(false)
        expect(zodEnvelope.safeParse(doc).success).toBe(false)
      })
    }
  }

  const hostileEnvelopes: [string, Record<string, unknown>][] = [
    ['version 2', { version: 2 }],
    ['id majuscule', { id: ID.toUpperCase() }],
    ['id v1', { id: '3f1c2a9e-7b4d-1e2a-9c1f-0a1b2c3d4e5f' }],
    ['date sans Z', { created_at: '2026-11-23T08:00:00+01:00' }],
    ['utilisateur négatif', { requested_by: { user_id: -1, username: 'admin' } }],
    ['nom invalide', { requested_by: { user_id: 1, username: 'Admin' } }],
    ['adresse piégée', { requested_by: { user_id: 1, username: 'admin', address: '192.0.2.1;id' } }],
    ['champ inconnu', { extra: true }],
    ['type différent', { type: 'run-selftest' }],
  ]
  for (const [label, patch] of hostileEnvelopes) {
    it(`enveloppe refusée : ${label}`, () => {
      const doc = envelope('set-hostname', { fqdn: 'analyse.exemple.test' }, patch)
      expect(contractValidator('set-hostname')(doc)).toBe(false)
      expect(envelopeSchema('set-hostname').safeParse(doc).success).toBe(false)
    })
  }
})

describe('résultat du helper', () => {
  const base = {
    version: 1, id: ID, type: 'set-hostname', origin: 'console', status: 'ok', code: 'OK', message: 'hostname set',
    received_at: '2026-11-23T08:00:01Z', started_at: '2026-11-23T08:00:01Z', finished_at: '2026-11-23T08:00:09Z',
    output: { fqdn: 'analyse.exemple.test' },
  }
  const cases: [string, Record<string, unknown>, boolean][] = [
    ['succès', {}, true],
    ['échec cohérent', { status: 'error', code: 'E_LOCKOUT' }, true],
    ['rejet sans id', { status: 'rejected', code: 'E_INVALID_NAME', id: null, type: null }, true],
    ['ok avec code d’erreur', { code: 'E_INTERNAL' }, false],
    ['erreur avec OK', { status: 'error' }, false],
    ['code inconnu', { status: 'error', code: 'E_WHATEVER' }, false],
    ['champ inconnu', { secret: 'x' }, false],
  ]
  for (const [label, patch, expected] of cases) {
    it(label, () => {
      const doc = { ...base, ...patch }
      expect(contractValidator('result')(doc)).toBe(expected)
      expect(resultSchema.safeParse(doc).success).toBe(expected)
    })
  }
})
