// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : règles pures de l'identité externe. Rôle le plus élevé ou
// refus (aucun rôle implicite), correspondance des groupes par DN ou nom
// court, identifiant de compte normalisé, échappement des filtres LDAP
// (injection), gabarits refusés, configuration LDAPS et OIDC (jamais de LDAP
// en clair ni d'émetteur HTTP), parcours OIDC à usage unique, erreurs sans
// texte libre.

import { describe, expect, it } from 'vitest'
import { groupMatches, groupShortName, matchedGroups, normalizeUsername, resolveRole } from '../../server/auth/roles'
import { buildFilter, escapeFilterValue, isValidFilterTemplate } from '../../server/auth/ldap-filter'
import { ldapConfigSchema, linkSchema, normalizeIssuer, oidcConfigSchema, parseLdapsUrl, providerCreateSchema } from '../../server/auth/config'
import { IdpError, classifyNetworkError } from '../../server/auth/errors'
import { clearPending, pendingCount, safeNext, savePending, takePending, PENDING_TTL_MS } from '../../server/auth/pending'

const ADMINS = 'cn=scanoria-admins,ou=groupes,dc=exemple,dc=test'

describe('resolveRole', () => {
  const table = [
    { group: 'scanoria-lecture', role: 'viewer' as const },
    { group: ADMINS, role: 'admin' as const },
    { group: 'CN=Scanoria-Ops, OU=Groupes, DC=exemple, DC=test', role: 'operator' as const },
  ]

  it('rend le rôle le plus élevé trouvé, quel que soit l\'ordre de la table', () => {
    expect(resolveRole(['cn=scanoria-lecture,ou=groupes,dc=exemple,dc=test', ADMINS], table)).toBe('admin')
    expect(resolveRole(['cn=scanoria-ops,ou=groupes,dc=exemple,dc=test'], table)).toBe('operator')
    expect(resolveRole(['scanoria-lecture'], table)).toBe('viewer')
    expect(resolveRole([ADMINS, 'cn=scanoria-lecture,ou=x'], [...table].reverse())).toBe('admin')
  })

  it('aucun groupe correspondant, ou table vide : null (refus, jamais de rôle par défaut)', () => {
    expect(resolveRole(['cn=autre,ou=groupes,dc=exemple,dc=test'], table)).toBeNull()
    expect(resolveRole([], table)).toBeNull()
    expect(resolveRole([ADMINS], [])).toBeNull()
    expect(resolveRole([''], [{ group: '', role: 'admin' }])).toBeNull()
    expect(resolveRole([ADMINS], [{ group: ADMINS, role: 'root' as never }])).toBeNull()
  })

  it('un DN complet ne correspond qu\'au même DN ; un nom court au premier RDN seulement', () => {
    expect(groupMatches(ADMINS, 'cn=scanoria-admins,ou=autres,dc=exemple,dc=test')).toBe(false)
    expect(groupMatches('cn=admins,ou=scanoria-admins,dc=exemple', 'scanoria-admins')).toBe(false)
    expect(groupMatches(ADMINS, 'SCANORIA-ADMINS')).toBe(true)
    expect(groupShortName('cn=a\\,b,ou=x')).toBe('a,b')
    expect(groupShortName('équipe')).toBe('équipe')
    expect(matchedGroups([ADMINS, 'cn=x'], table)).toEqual([ADMINS])
  })
})

describe('normalizeUsername', () => {
  it('identifiant de console sûr, ou null', () => {
    expect(normalizeUsername('Jean.Dupont@exemple.test')).toBe('jean.dupont-exemple.test')
    expect(normalizeUsername('Éloïse')).toBe('eloise')
    expect(normalizeUsername('EXEMPLE\\jdupont')).toBe('exemple-jdupont')
    expect(normalizeUsername('  -_.alice')).toBe('alice')
    expect(normalizeUsername('a'.repeat(100))).toHaveLength(64)
    expect(normalizeUsername('---')).toBeNull()
    expect(normalizeUsername('')).toBeNull()
    expect(normalizeUsername('漢字')).toBeNull()
  })
})

describe('filtres LDAP (RFC 4515)', () => {
  it('échappe les caractères qui changeraient le filtre, et tout octet non imprimable', () => {
    expect(escapeFilterValue('*)(uid=*))(|(uid=*')).toBe('\\2a\\29\\28uid=\\2a\\29\\29\\28|\\28uid=\\2a')
    expect(escapeFilterValue('a\\b\0c')).toBe('a\\5cb\\00c')
    expect(escapeFilterValue('é')).toBe('\\c3\\a9')
    expect(escapeFilterValue(Buffer.from([0x00, 0xff, 0x41]))).toBe('\\00\\ff\\41')
  })

  it('gabarit : remplit {username} et {dn} échappés ; jeton manquant refusé', () => {
    expect(buildFilter('(&(objectClass=person)(uid={username}))', { username: 'x*' })).toBe('(&(objectClass=person)(uid=x\\2a))')
    expect(buildFilter('(member={dn})', { dn: 'uid=a(b),dc=x' })).toBe('(member=uid=a\\28b\\29,dc=x)')
    expect(() => buildFilter('(uid={username})', {})).toThrow()
  })

  it('gabarits refusés : déséquilibrés, multiples, jetons inconnus, retours à la ligne', () => {
    expect(isValidFilterTemplate('(uid={username})', '{username}')).toBe(true)
    expect(isValidFilterTemplate('(&(a=\\29)(uid={username}))', '{username}')).toBe(true)
    for (const bad of ['uid={username}', '(uid={username}', '(uid={username}))', '(a=b)(uid={username})', '(uid={user})', '(uid=x)', '(uid={username})\n', '']) {
      expect(isValidFilterTemplate(bad, '{username}'), bad).toBe(false)
    }
    expect(isValidFilterTemplate(`(${'a'.repeat(1100)})`)).toBe(false)
  })
})

describe('configuration', () => {
  const ldap = { url: 'ldaps://annuaire.exemple.test', bind_dn: 'cn=scanoria,dc=exemple,dc=test', user_base: 'dc=exemple,dc=test' }

  it('LDAPS seulement : ldap://, STARTTLS, identifiants ou chemin refusés', () => {
    expect(parseLdapsUrl('ldaps://annuaire.exemple.test')).toEqual({ host: 'annuaire.exemple.test', port: 636 })
    expect(parseLdapsUrl('ldaps://192.0.2.10:3269')).toEqual({ host: '192.0.2.10', port: 3269 })
    for (const bad of [`ldap${''}://annuaire.exemple.test`, 'ldaps://u:p@annuaire.exemple.test', 'ldaps://annuaire.exemple.test/dc=x', 'ldaps://annuaire.exemple.test?x', 'https://annuaire.exemple.test', 'pas une url']) {
      expect(parseLdapsUrl(bad), bad).toBeNull()
    }
    const parsed = ldapConfigSchema.parse(ldap)
    expect(parsed).toMatchObject({ group_mode: 'memberOf', timeout_s: 10, sync: true, name_attribute: 'displayName' })
    expect(parsed.user_filter).toContain('{username}')
    expect(ldapConfigSchema.safeParse({ ...ldap, url: `ldap${''}://annuaire.exemple.test` }).success).toBe(false)
    expect(ldapConfigSchema.safeParse({ ...ldap, group_mode: 'search' }).success).toBe(false)
    expect(ldapConfigSchema.safeParse({ ...ldap, group_mode: 'search', group_base: 'ou=groupes,dc=exemple,dc=test' }).success).toBe(true)
    expect(ldapConfigSchema.safeParse({ ...ldap, user_filter: '(uid=*)' }).success).toBe(false)
    expect(ldapConfigSchema.safeParse({ ...ldap, bind_password: 'x' }).success).toBe(false)
    expect(ldapConfigSchema.safeParse({ ...ldap, ca: '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----' }).success).toBe(false)
    expect(ldapConfigSchema.safeParse({ ...ldap, ca: '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' }).success).toBe(true)
  })

  it('OIDC : émetteur HTTPS normalisé, openid obligatoire, aucune clé inconnue (aucun secret dans config)', () => {
    expect(normalizeIssuer('https://idp.exemple.test/realms/x/')).toBe('https://idp.exemple.test/realms/x')
    expect(normalizeIssuer(`http${''}://idp.exemple.test`)).toBeNull()
    expect(normalizeIssuer('https://u@idp.exemple.test')).toBeNull()
    expect(normalizeIssuer('https://idp.exemple.test/a/../b')).toBeNull()
    expect(normalizeIssuer('::')).toBeNull()
    const c = oidcConfigSchema.parse({ issuer: 'https://idp.exemple.test/', client_id: 'console' })
    expect(c).toMatchObject({ issuer: 'https://idp.exemple.test', scopes: ['openid', 'profile', 'email'], groups_claim: 'groups', username_claim: 'preferred_username' })
    expect(oidcConfigSchema.safeParse({ issuer: 'https://idp.exemple.test', client_id: 'c', scopes: ['profile'] }).success).toBe(false)
    expect(oidcConfigSchema.safeParse({ issuer: 'https://idp.exemple.test', client_id: 'c', client_secret: 's' }).success).toBe(false)
    expect(oidcConfigSchema.safeParse({ issuer: 'https://idp.exemple.test', client_id: 'c', display_name: '<b>' }).success).toBe(false)
  })

  it('création : secret obligatoire pour LDAP, facultatif pour OIDC ; rattachement : sujet ou identifiant', () => {
    expect(providerCreateSchema.safeParse({ kind: 'ldap', name: 'annuaire', config: ldap }).success).toBe(false)
    expect(providerCreateSchema.safeParse({ kind: 'ldap', name: 'annuaire', config: ldap, secret: 'x' }).success).toBe(true)
    expect(providerCreateSchema.safeParse({ kind: 'oidc', name: 'sso', config: { issuer: 'https://idp.exemple.test', client_id: 'c' } }).success).toBe(true)
    expect(providerCreateSchema.safeParse({ kind: 'oidc', name: 'SSO', config: { issuer: 'https://idp.exemple.test', client_id: 'c' } }).success).toBe(false)
    const uuid = '0e8f7c7a-1b2c-4d3e-8f90-123456789abc'
    expect(linkSchema.safeParse({ user_id: 1, provider_id: uuid, subject: 's' }).success).toBe(true)
    expect(linkSchema.safeParse({ user_id: 1, provider_id: uuid }).success).toBe(false)
    expect(linkSchema.safeParse({ user_id: 1, provider_id: uuid, subject: 's', username: 'u' }).success).toBe(false)
  })
})

describe('parcours OIDC en cours', () => {
  const flow = { providerId: 'p', state: 's'.repeat(43), nonce: 'n', verifier: 'v', redirectUri: 'https://analyse.exemple.test/api/auth/oidc/callback', mode: 'login' as const, testerId: null, next: '/' }

  it('usage unique, state comparé, expiration, cookie mal formé', () => {
    clearPending()
    const id = savePending(flow)
    expect(takePending(id, 'autre')).toBeNull()
    // L'entrée est consommée même sur un state faux : un second essai échoue aussi.
    expect(takePending(id, flow.state)).toBeNull()
    const id2 = savePending(flow)
    expect(takePending(id2, flow.state)).toMatchObject({ providerId: 'p' })
    expect(takePending(id2, flow.state)).toBeNull()
    const id3 = savePending(flow, 1000)
    expect(takePending(id3, flow.state, 1000 + PENDING_TTL_MS)).toBeNull()
    expect(takePending(undefined, flow.state)).toBeNull()
    expect(takePending('court', flow.state)).toBeNull()
    expect(takePending('x'.repeat(43), undefined)).toBeNull()
  })

  it('nombre borné : les plus anciens sont oubliés ; expirés purgés', () => {
    clearPending()
    for (let i = 0; i < 1005; i++) savePending(flow)
    expect(pendingCount()).toBeLessThanOrEqual(1000)
    savePending(flow, Date.now() + PENDING_TTL_MS + 1)
    expect(pendingCount()).toBe(1)
    clearPending()
  })

  it('chemin de retour : console seulement', () => {
    expect(safeNext('/projects?x=1')).toBe('/projects?x=1')
    for (const bad of ['//exemple.test', '/\\exemple.test', 'https://exemple.test', '/api/auth/logout', 'javascript:alert(1)', 42, undefined, '/a b']) {
      expect(safeNext(bad), String(bad)).toBe('/')
    }
  })
})

describe('erreurs', () => {
  it('codes stables, détail limité à un code système', () => {
    expect(new IdpError('E_IDP_TLS', 'CERT_HAS_EXPIRED').detail).toBe('CERT_HAS_EXPIRED')
    expect(new IdpError('E_IDP_TLS', 'mot de passe: secret').detail).toBeNull()
    expect(classifyNetworkError(Object.assign(new Error('x'), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' })).code).toBe('E_IDP_TLS')
    expect(classifyNetworkError(Object.assign(new Error('x'), { code: 'E_FORGE_RESOLVED_LOCAL' })).code).toBe('E_IDP_BLOCKED')
    expect(classifyNetworkError(Object.assign(new Error('x'), { name: 'TimeoutError' })).code).toBe('E_IDP_TIMEOUT')
    expect(classifyNetworkError(Object.assign(new Error('x'), { code: 'ECONNREFUSED' })).code).toBe('E_IDP_UNREACHABLE')
    const e = new IdpError('E_IDP_BIND')
    expect(classifyNetworkError(e)).toBe(e)
    expect(classifyNetworkError('?').code).toBe('E_IDP_UNREACHABLE')
  })
})
