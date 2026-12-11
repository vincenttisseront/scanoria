// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 54 (0.10, chantier E, J14) : modèle d'URL de recette et
// correspondance de l'URL rapportée par la CD. Cas hostiles : adresses
// littérales, bouclage, joker mal placé, identifiants, requête, fragment,
// chemins encodés, sortie du préfixe, label supplémentaire.

import { describe, expect, it } from 'vitest'
import { gateState } from '../../server/release/gate'
import { attestationSha256, hasRecette, isRecetteRun, matchRecetteUrl, parsePattern, policyOf, recetteDeclareSchema, recetteReportSchema } from '../../server/deploy/recette'

// Schéma en clair assemblé : aucune URL non chiffrée littérale dans le code.
const PLAIN = ['ht', 'tp'].join('')
const P = 'https://*.recette.exemple.test'

describe('parsePattern', () => {
  it('accepte un nom exact, un joker en premier label, un port et un préfixe', () => {
    expect(parsePattern('https://recette.exemple.test')).toEqual({ scheme: 'https', wildcard: false, host: 'recette.exemple.test', port: '', path: '' })
    expect(parsePattern(P)).toMatchObject({ wildcard: true, host: 'recette.exemple.test' })
    expect(parsePattern('https://*.recette.exemple.test:8443/app/')).toMatchObject({ port: '8443', path: '/app' })
    expect(parsePattern(`${PLAIN}://app.recette.exemple.test`)).toMatchObject({ scheme: PLAIN })
  })

  it.each([
    ['adresse IPv4', 'https://192.0.2.10'],
    ['adresse IPv6', 'https://[2001:db8::1]'],
    ['localhost', 'https://localhost:8443'],
    ['nom .localhost', 'https://app.localhost'],
    ['nom .local', 'https://app.recette.local'],
    ['joker seul', 'https://*.test'],
    ['joker partiel', 'https://app*.recette.exemple.test'],
    ['joker au milieu', 'https://app.*.exemple.test'],
    ['double joker', 'https://*.*.exemple.test'],
    ['identifiants', 'https://user:pass@recette.exemple.test'],
    ['requête', 'https://recette.exemple.test/?next=x'],
    ['fragment', 'https://recette.exemple.test/#x'],
    ['schéma ftp', 'ftp://recette.exemple.test'],
    ['port 0', 'https://recette.exemple.test:0'],
    ['port trop grand', 'https://recette.exemple.test:70000'],
    ['chemin ..', 'https://recette.exemple.test/a/../b'],
    ['chemin encodé', 'https://recette.exemple.test/a%2e%2e/b'],
    ['contre-oblique', 'https://recette.exemple.test\\a'],
    ['espace', 'https://recette.exemple.test/a b'],
    ['label invalide', 'https://-x.exemple.test'],
    ['un seul label', 'https://recette'],
  ])('refuse : %s', (_label, raw) => {
    expect(parsePattern(raw)).toBeNull()
  })

  it('refuse une valeur qui n\'est pas une chaîne ou trop longue', () => {
    expect(parsePattern(42 as never)).toBeNull()
    expect(parsePattern(`https://${'a'.repeat(300)}.exemple.test`)).toBeNull()
  })
})

describe('matchRecetteUrl', () => {
  it('port par défaut du schéma : équivalent à son absence', () => {
    expect(parsePattern('https://*.recette.exemple.test:443')?.port).toBe('')
    expect(matchRecetteUrl('https://*.recette.exemple.test:443', 'https://pr-1.recette.exemple.test/')).toBe('https://pr-1.recette.exemple.test/')
    expect(matchRecetteUrl('https://*.recette.exemple.test', 'https://pr-1.recette.exemple.test:443/')).toBe('https://pr-1.recette.exemple.test/')
    expect(matchRecetteUrl('https://*.recette.exemple.test:8443', 'https://pr-1.recette.exemple.test/')).toBeNull()
  })

  it('statut de release : recette défavorable ou jamais conclue = bloquant', () => {
    const base = { tag: 'v1', verdict: 'passed', verdict_details: null, scan_status: 'done', report_status: 'signed' }
    expect(gateState({ ...base, recette_state: 'failed' }, 'fr')).toMatchObject({ state: 'failure', description: 'v1 : recette (DAST) défavorable : bloquant' })
    expect(gateState({ ...base, recette_state: null, recette_expected: true }, 'en').state).toBe('failure')
    expect(gateState({ ...base, report_status: null, recette_state: null, recette_expected: true }, 'fr').state).toBe('pending')
    expect(gateState({ ...base, verdict: 'failed', recette_state: 'passed' }, 'fr').state).toBe('failure')
  })

  it('accepte exactement un label de plus sous le joker', () => {
    expect(matchRecetteUrl(P, 'https://pr-12.recette.exemple.test')).toBe('https://pr-12.recette.exemple.test/')
    expect(matchRecetteUrl(P, 'https://PR-12.recette.exemple.test/login')).toBe('https://pr-12.recette.exemple.test/login')
  })

  it.each([
    ['deux labels de plus', 'https://a.b.recette.exemple.test'],
    ['le suffixe seul', 'https://recette.exemple.test'],
    ['un autre domaine', 'https://pr-12.recette.exemple.test.attaquant.test'],
    ['suffixe collé', 'https://pr-12recette.exemple.test'],
    ['schéma différent', `${PLAIN}://pr-12.recette.exemple.test`],
    ['port différent', 'https://pr-12.recette.exemple.test:8443'],
    ['identifiants', 'https://x@pr-12.recette.exemple.test'],
    ['requête', 'https://pr-12.recette.exemple.test/?redirect=https://autre.exemple.test'],
    ['fragment', 'https://pr-12.recette.exemple.test/#a'],
    ['chemin encodé', 'https://pr-12.recette.exemple.test/%2e%2e/admin'],
    ['octet nul', 'https://pr-12.recette.exemple.test/%00'],
    ['adresse littérale', 'https://192.0.2.10'],
    ['texte non normalisé', 'https://pr-12.recette.exemple.test.:443'],
    ['URL invalide', 'https://'],
    ['trop longue', `https://pr-12.recette.exemple.test/${'a'.repeat(500)}`],
  ])('refuse : %s', (_label, url) => {
    expect(matchRecetteUrl(P, url)).toBeNull()
  })

  it('préfixe de chemin : seulement dessous, jamais à côté', () => {
    const p = 'https://recette.exemple.test/app'
    expect(matchRecetteUrl(p, 'https://recette.exemple.test/app')).toBe('https://recette.exemple.test/app')
    expect(matchRecetteUrl(p, 'https://recette.exemple.test/app/x')).toBe('https://recette.exemple.test/app/x')
    expect(matchRecetteUrl(p, 'https://recette.exemple.test/application')).toBeNull()
    expect(matchRecetteUrl(p, 'https://recette.exemple.test/')).toBeNull()
    expect(matchRecetteUrl(p, 'https://autre.exemple.test/app')).toBeNull()
  })

  it('port déclaré : identique exigé', () => {
    const p = 'https://*.recette.exemple.test:8443'
    expect(matchRecetteUrl(p, 'https://a.recette.exemple.test:8443/')).toBe('https://a.recette.exemple.test:8443/')
    expect(matchRecetteUrl(p, 'https://a.recette.exemple.test/')).toBeNull()
  })

  it('modèle invalide : rien ne correspond', () => {
    expect(matchRecetteUrl('https://192.0.2.10', 'https://192.0.2.10/')).toBeNull()
    expect(matchRecetteUrl(P, 42 as never)).toBeNull()
  })
})

describe('schémas et aides', () => {
  const policy = { url_pattern: P, owner: 'Équipe recette', attestation: 'Autorisation du responsable sécurité', ttl_minutes: 60, declared_by: 1, declared_at: '2026-11-29T10:00:00Z' }

  it('politique : relue strictement depuis la configuration', () => {
    expect(policyOf({ recette: policy })).toEqual({ ...policy, active: false })
    expect(policyOf({ recette: { ...policy, url_pattern: 'https://192.0.2.10' } })).toBeNull()
    expect(policyOf({ recette: { ...policy, extra: 1 } })).toBeNull()
    expect(policyOf({})).toBeNull()
    expect(policyOf(null)).toBeNull()
    expect(hasRecette({ recette: { invalide: true } })).toBe(true)
    expect(hasRecette({ recette: null })).toBe(false)
    expect(isRecetteRun({ kind: 'cd-trigger', config: { recette: policy } })).toBe(true)
    expect(isRecetteRun({ kind: 'gitops-pr', config: { recette: policy } })).toBe(false)
  })

  it('déclaration : durée bornée, défaut de 120 minutes, champs inconnus refusés', () => {
    const base = { url_pattern: P, owner: 'x', attestation: 'au moins dix caractères' }
    expect(recetteDeclareSchema.parse(base).ttl_minutes).toBe(120)
    expect(recetteDeclareSchema.safeParse({ ...base, ttl_minutes: 5 }).success).toBe(false)
    expect(recetteDeclareSchema.safeParse({ ...base, ttl_minutes: 2000 }).success).toBe(false)
    expect(recetteDeclareSchema.safeParse({ ...base, attestation: 'court' }).success).toBe(false)
    expect(recetteDeclareSchema.safeParse({ ...base, declared_by: 1 }).success).toBe(false)
  })

  it('DAST actif (1.1.40) : passif par défaut, confirmation exigée, ancienne politique relue en passif', () => {
    const base = { url_pattern: P, owner: 'x', attestation: 'au moins dix caractères' }
    expect(recetteDeclareSchema.parse(base).active).toBeUndefined()
    expect(recetteDeclareSchema.safeParse({ ...base, active: true }).success).toBe(false)
    expect(recetteDeclareSchema.safeParse({ ...base, active: true, confirm_active: false }).success).toBe(false)
    expect(recetteDeclareSchema.parse({ ...base, active: true, confirm_active: true }).active).toBe(true)
    expect(policyOf({ recette: { ...base, ttl_minutes: 60, declared_by: 1, declared_at: '2026-11-29T10:00:00Z' } })?.active).toBe(false)
    expect(policyOf({ recette: { ...base, ttl_minutes: 60, declared_by: 1, declared_at: '2026-11-29T10:00:00Z', active: true } })?.active).toBe(true)
  })

  it('rapport de la CD : URL ou destruction, rien d\'autre', () => {
    const id = '00000000-0000-4000-8000-000000000001'
    expect(recetteReportSchema.safeParse({ scan_id: id, url: 'https://a.recette.exemple.test' }).success).toBe(true)
    expect(recetteReportSchema.safeParse({ scan_id: id, state: 'destroyed' }).success).toBe(true)
    expect(recetteReportSchema.safeParse({ scan_id: id, state: 'created' }).success).toBe(false)
    expect(recetteReportSchema.safeParse({ scan_id: 'x', url: 'https://a.recette.exemple.test' }).success).toBe(false)
  })

  it('empreinte de l\'attestation : SHA-256 stable', () => {
    expect(attestationSha256('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  })
})
