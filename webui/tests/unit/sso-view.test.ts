// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Connexion unique des modules (1.0, chantier B) : vue d'un module, décision de
// rejouer la demande, lecture de l'état publié par le helper (fichier hostile).

import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { needsReconcile, readSsoStatus, ssoChangeSchema, ssoView, type ActiveOidc } from '../../server/sso/index'
import type { InstalledModule } from '../../server/utils/catalog'

const DT = {
  id: 'dependency-track', version: '4.14.7', type: 'service', status: 'healthy', enabled: true,
  installed_at: '2026-11-29T08:00:00Z', options: {}, route: { hostname: 'dtrack.analyse.exemple.test', url: 'https://dtrack.analyse.exemple.test' },
} as unknown as InstalledModule
const PROVIDER: ActiveOidc = {
  id: '4d6c2b1a-9e8f-4a7b-8c6d-5e4f3a2b1c0d', name: 'entreprise', issuer: 'https://idp.exemple.test/realms/scanoria',
  clientId: 'scanoria-console', public: true, groupsClaim: 'groups', groups: 2, updatedAt: '2026-11-29T08:00:00.000Z',
}

describe('sso : vue d\'un module', () => {
  it('module sans OIDC : non disponible, raison donnée', () => {
    const sonar = { ...DT, id: 'sonarqube' } as InstalledModule
    const v = ssoView({ moduleId: 'sonarqube', installed: sonar, provider: PROVIDER, setting: undefined, status: undefined, isAdmin: true })
    expect(v).toMatchObject({ supported: false, state: 'unsupported', unsupported_reason: 'community-no-oidc', proposed: false, redirect_uri: null })
    expect(ssoView({ moduleId: 'defectdojo', installed: sonar, provider: PROVIDER, setting: undefined, status: undefined, isAdmin: true }).unsupported_reason).toBe('pro-only')
  })

  it('proposition automatique quand un fournisseur est actif, jusqu\'à « plus tard »', () => {
    const v = ssoView({ moduleId: 'dependency-track', installed: DT, provider: PROVIDER, setting: undefined, status: undefined, isAdmin: true })
    expect(v).toMatchObject({ supported: true, ready: true, state: 'disabled', proposed: true, effective_client_id: 'scanoria-console' })
    expect(v.redirect_uri).toBe('https://dtrack.analyse.exemple.test/static/oidc-callback.html')
    expect(ssoView({ moduleId: 'dependency-track', installed: DT, provider: PROVIDER, setting: { enabled: false, client_id: null, declined: true }, status: undefined, isAdmin: true }).proposed).toBe(false)
    expect(ssoView({ moduleId: 'dependency-track', installed: DT, provider: null, setting: undefined, status: undefined, isAdmin: true }).proposed).toBe(false)
  })

  it('client confidentiel : aucun identifiant effectif sans client public déclaré', () => {
    const v = ssoView({ moduleId: 'dependency-track', installed: DT, provider: { ...PROVIDER, public: false }, setting: undefined, status: undefined, isAdmin: true })
    expect(v.effective_client_id).toBeNull()
    const w = ssoView({ moduleId: 'dependency-track', installed: DT, provider: { ...PROVIDER, public: false }, setting: { enabled: true, client_id: 'scanoria-dtrack', declined: false }, status: undefined, isAdmin: true })
    expect(w.effective_client_id).toBe('scanoria-dtrack')
  })

  it('lecteur : ni émetteur, ni identifiant client, ni adresse de rappel', () => {
    const v = ssoView({ moduleId: 'dependency-track', installed: DT, provider: PROVIDER, setting: { enabled: true, client_id: 'scanoria-dtrack', declined: false }, status: { state: 'active', issuer: PROVIDER.issuer, client_id: 'scanoria-dtrack' }, isAdmin: false })
    expect(v).toMatchObject({ state: 'active', issuer: null, client_id: null, effective_client_id: null, redirect_uri: null })
    expect(JSON.stringify(v)).not.toContain('idp.exemple.test')
  })

  it('module arrêté : non applicable ; retour au compte local signalé', () => {
    expect(ssoView({ moduleId: 'dependency-track', installed: { ...DT, enabled: false } as InstalledModule, provider: PROVIDER, setting: undefined, status: undefined, isAdmin: true }).state).toBe('unavailable')
    const v = ssoView({ moduleId: 'dependency-track', installed: DT, provider: null, setting: { enabled: true, client_id: null, declined: false }, status: { state: 'disabled', reason: 'provider-removed', reverted: true }, isAdmin: true })
    expect(v).toMatchObject({ state: 'disabled', reverted: true, reason: 'provider-removed' })
  })
})

describe('sso : demande à rejouer', () => {
  const active = { state: 'active' as const, provider_id: PROVIDER.id, applied_at: '2026-11-29T09:00:00Z' }
  const wanted = { enabled: true, client_id: null, declined: false }
  it('fournisseur retiré, changé ou modifié après application', () => {
    expect(needsReconcile({ installed: DT, provider: PROVIDER, setting: wanted, status: active })).toBeNull()
    expect(needsReconcile({ installed: DT, provider: null, setting: wanted, status: active })).toBe('provider-removed')
    expect(needsReconcile({ installed: DT, provider: { ...PROVIDER, id: '00000000-0000-4000-8000-000000000000' }, setting: wanted, status: active })).toBe('provider-changed')
    expect(needsReconcile({ installed: DT, provider: { ...PROVIDER, updatedAt: '2026-11-29T10:00:00Z' }, setting: wanted, status: active })).toBe('provider-changed')
    expect(needsReconcile({ installed: DT, provider: PROVIDER, setting: { ...wanted, enabled: false }, status: active })).toBe('not-wanted')
  })
  it('module réinstallé (état oublié) ; module arrêté jamais touché', () => {
    expect(needsReconcile({ installed: DT, provider: PROVIDER, setting: wanted, status: undefined })).toBe('reinstalled')
    expect(needsReconcile({ installed: DT, provider: PROVIDER, setting: undefined, status: undefined })).toBeNull()
    expect(needsReconcile({ installed: { ...DT, status: 'failed' } as InstalledModule, provider: null, setting: wanted, status: active })).toBeNull()
  })
})

describe('sso : corps et état publié', () => {
  it('corps strict : ni secret, ni émetteur, identifiant client borné', () => {
    expect(ssoChangeSchema.safeParse({ enabled: true }).success).toBe(true)
    expect(ssoChangeSchema.safeParse({ enabled: true, client_id: 'scanoria-dtrack' }).success).toBe(true)
    expect(ssoChangeSchema.safeParse({ enabled: true, client_secret: 'x' }).success).toBe(false)
    expect(ssoChangeSchema.safeParse({ enabled: true, issuer: 'https://evil.exemple.test' }).success).toBe(false)
    expect(ssoChangeSchema.safeParse({ enabled: true, client_id: 'a b' }).success).toBe(false)
    expect(ssoChangeSchema.safeParse({ enabled: true, client_id: 'x'.repeat(201) }).success).toBe(false)
  })

  let dir: string
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'scanoria-sso-'))
  })
  afterAll(async () => {
    await rm(dir, { recursive: true, force: true })
  })
  it('fichier absent, illisible ou hostile : rien de retenu', async () => {
    expect(await readSsoStatus(join(dir, 'absent.json'))).toEqual({})
    await writeFile(join(dir, 'bad.json'), '{not json')
    expect(await readSsoStatus(join(dir, 'bad.json'))).toEqual({})
    await writeFile(join(dir, 'hostile.json'), JSON.stringify({ modules: {
      'dependency-track': { state: 'pwned' },
      'sonarqube': { state: 'active' },
      '__proto__': { state: 'active' },
    } }))
    expect(await readSsoStatus(join(dir, 'hostile.json'))).toEqual({})
    await writeFile(join(dir, 'ok.json'), JSON.stringify({ version: 1, modules: { 'dependency-track': { state: 'active', provider_id: PROVIDER.id, code: 'E_SSO_ISSUER', error: 'x' } } }))
    expect((await readSsoStatus(join(dir, 'ok.json')))['dependency-track']).toMatchObject({ state: 'active', code: 'E_SSO_ISSUER' })
  })
})
