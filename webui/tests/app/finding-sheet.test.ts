// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Fiche d'un résultat dans le panneau latéral : repères (correctif suggéré,
// atteignabilité, exploitation), passage au résultat voisin sans quitter la
// liste (boutons, touches J et K), adresse partageable, ligne mise en évidence.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { bodyText, calls, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import FindingsPage from '~/pages/findings/index.vue'
import KeyFacts from '~/components/findings/KeyFacts.vue'

const { navigate } = vi.hoisted(() => ({ navigate: vi.fn() }))
mockNuxtImport('navigateTo', () => navigate)

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  navigate.mockReset()
  setUser('viewer')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const P1 = '11111111-1111-4111-8111-111111111111'
const ids = ['aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3'] as const
const base = {
  project_id: P1, project_slug: 'demo', project_name: 'Démo', fingerprint: 'f'.repeat(64), tool: 'trivy', native_severity: 'HIGH',
  malicious: false, secret_type: null, secret_state: null, status: 'new', status_until: null, is_new: false,
  first_seen_at: '2026-12-01T08:00:00Z', updated_at: '2026-12-01T08:00:00Z', path: null, start_line: null, vuln_ids: [], package: null, group: null,
}
const ROWS = [
  { ...base, id: ids[0], rule_id: 'CVE-2026-1', category: 'sca', severity: 'critical', title: 'tar : écrasement de fichier', vuln_ids: ['CVE-2026-1'],
    package: { ecosystem: 'npm', name: 'tar', version: '6.1.11', fixed: ['6.2.1', '7.0.0'] }, kev: true, epss: 0.42 },
  { ...base, id: ids[1], rule_id: 'sql-injection', category: 'sast', severity: 'high', title: 'Injection SQL', path: 'src/db.ts', start_line: 12 },
  { ...base, id: ids[2], rule_id: 'generic-api-key', category: 'secrets', severity: 'high', title: 'Clé d’API', path: 'config/prod.yml', start_line: 3, secret_type: 'generic-api-key', secret_state: 'to-revoke' },
]
const detailOf = (r: Record<string, unknown>) => ({ ...r, message: null, end_line: null, snippet: null, cwe: [], status_reason: null, status_by: null,
  status_at: null, secret_state_by: null, secret_state_at: null, first_commit: null, last_commit: null, accepted_expired: false, revoke_pending_days: null, scans: [] })

function routes() {
  route('GET', '/api/findings', () => ({ items: ROWS, total: ROWS.length }))
  route('GET', '/api/findings/summary', () => ({ projects: [] }))
  for (const r of ROWS) route('GET', `/api/findings/${r.id}`, () => detailOf(r))
  route('GET', '/api/ai/output', () => ({ enabled: true, opt_out: false, task: { id: 't1', status: 'done', model: 'qwen3:14b', output: { reachability: 'improbable' } } }))
  route('GET', `/api/findings/${ids[1]}/fix`, () => ({ remediation: { state: 'open', pr_number: 17 }, task: null }))
}
const apiErr = () => Object.assign(new Error('E_NOT_FOUND'), { statusCode: 404, data: { code: 'E_NOT_FOUND' } })
const q = (sel: string) => document.body.querySelector<HTMLElement>(sel)
const fact = (key: string) => q(`[data-fact="${key}"]`)

describe('fiche d’un résultat', () => {
  it('repères d’une vulnérabilité de dépendance : version corrigée, atteignabilité de l’IA, KEV', async () => {
    routes()
    await mountIn(FindingsPage, { route: `/findings?finding=${ids[0]}` })
    await settle()
    await settle()
    expect(fact('fix')!.textContent).toContain('Mettre à jour tar vers 6.2.1')
    expect(fact('fix')!.textContent).toContain('Version installée : 6.1.11 · aussi corrigé en 7.0.0')
    expect(fact('reach')!.textContent).toContain('Appel improbable')
    expect(fact('reach')!.dataset.tone).toBe('success')
    expect(fact('reach')!.textContent).toContain('Proposé par IA (qwen3:14b), sans effet sur le verdict')
    expect(fact('exploit')!.textContent).toContain('Exploitée activement (KEV)')
    expect(fact('exploit')!.dataset.tone).toBe('error')
    expect(callsTo('GET', '/api/ai/output')[0]!.query).toMatchObject({ kind: 'assess-reachability', subject_id: ids[0] })
    expect(q('[data-testid="finding-nav"]')!.textContent).toContain('1 sur 3')
  })

  it('suivant, précédent, touches J et K ; adresse mise à jour ; ligne en évidence', async () => {
    routes()
    const w = await mountIn(FindingsPage, { route: '/findings' })
    await settle()
    await w.findAll('tbody tr')[0]!.trigger('click')
    await settle()
    expect(navigate).toHaveBeenCalledWith({ path: '/findings', query: { finding: ids[0] } }, { replace: true })
    expect(w.findAll('tbody tr')[0]!.classes().join(' ')).toContain('bg-primary/5')
    expect((q('[data-testid="finding-prev"]') as HTMLButtonElement).disabled).toBe(true)
    await click(q('[data-testid="finding-next"]')!)
    await settle()
    await settle()
    expect(bodyText()).toContain('2 sur 3')
    // Correctif I4 déjà en PR brouillon.
    expect(fact('fix')!.textContent).toContain('PR brouillon n° 17 ouverte')
    expect(fact('reach')).toBeNull()
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'j' }))
    await settle()
    await settle()
    expect(bodyText()).toContain('3 sur 3')
    expect(fact('fix')!.textContent).toContain('Révoquer le secret')
    expect((q('[data-testid="finding-next"]') as HTMLButtonElement).disabled).toBe(true)
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k' }))
    await settle()
    await settle()
    expect(bodyText()).toContain('2 sur 3')
    expect(callsTo('GET', `/api/findings/${ids[1]}`)).toHaveLength(2)
  })

  it('copie du lien du résultat', async () => {
    routes()
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    await mountIn(FindingsPage, { route: `/findings?finding=${ids[1]}` })
    await settle()
    await click(q('[data-testid="finding-copy-link"]')!)
    await settle()
    expect(writeText).toHaveBeenCalledWith(`${window.location.origin}/findings?finding=${ids[1]}`)
  })
})

describe('fiche : garde-fous de la navigation', () => {
  it('J et K sans effet derrière la modale de motif ; motif jamais envoyé à un autre résultat', async () => {
    setUser('operator')
    routes()
    route('POST', `/api/findings/${ids[0]}/status`, () => detailOf(ROWS[0]!))
    const w = await mountIn(FindingsPage, { route: `/findings?finding=${ids[0]}` })
    await settle()
    const vm = w.vm as unknown as { askReason: (m: string) => void, reasonOpen: boolean, submitReason: () => Promise<void>, openDetail: (id: string) => Promise<void>, reasonForm: { reason: string } }
    vm.askReason('false-positive')
    await settle()
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'j' }))
    await settle()
    expect(callsTo('GET', `/api/findings/${ids[1]}`)).toHaveLength(0)
    // Même si le résultat affiché change par un autre chemin, rien n'est envoyé.
    await vm.openDetail(ids[1])
    await settle()
    vm.reasonForm.reason = 'Code de test'
    await vm.submitReason()
    expect(callsTo('POST', `/api/findings/${ids[1]}/status`)).toHaveLength(0)
    expect(vm.reasonOpen).toBe(false)
  })

  it('panneau fermé : J sans effet ; résultat hors de la liste signalé', async () => {
    routes()
    route('GET', '/api/findings/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', () => detailOf({ ...ROWS[1]!, id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }))
    await mountIn(FindingsPage, { route: '/findings' })
    await settle()
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'j' }))
    await settle()
    expect(calls.filter(c => /^\/api\/findings\/[0-9a-f-]{36}$/.test(c.path))).toHaveLength(0)
    resetApi()
    clearBody()
    routes()
    route('GET', '/api/findings/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', () => detailOf({ ...ROWS[1]!, id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }))
    await mountIn(FindingsPage, { route: '/findings?finding=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' })
    await settle()
    expect(q('[data-testid="finding-position"]')!.textContent).toContain('hors de la liste affichée')
    expect((q('[data-testid="finding-next"]') as HTMLButtonElement).disabled).toBe(true)
  })

  it('l’échec d’une ouverture dépassée ne ferme pas la fiche suivante', async () => {
    routes()
    let release: () => void = () => {}
    route('GET', `/api/findings/${ids[2]}`, () => new Promise((_r, reject) => {
      release = () => reject(apiErr())
    }))
    const w = await mountIn(FindingsPage, { route: '/findings' })
    await settle()
    const vm = w.vm as unknown as { openDetail: (id: string) => Promise<void>, detailOpen: boolean }
    void vm.openDetail(ids[2])
    await settle()
    await vm.openDetail(ids[1])
    await settle()
    release()
    await new Promise(r => setTimeout(r, 200))
    await settle()
    expect(vm.detailOpen).toBe(true)
    expect(bodyText()).toContain('Injection SQL')
  })
})

describe('repères de la fiche', () => {
  const props = { findingId: ids[0], category: 'sca', package: null, vulnIds: [], secretType: null, secretState: null }

  it('dépendance sans version corrigée, IA non activée, EPSS seul', async () => {
    route('GET', '/api/ai/output', () => ({ enabled: false, opt_out: false, task: null }))
    await mountIn(KeyFacts, { props: { ...props, vulnIds: ['CVE-2026-2'], package: { ecosystem: 'npm', name: 'x', version: '1.0.0', fixed: [] }, epss: 0.2 } })
    await settle()
    expect(fact('fix')!.textContent).toContain('Aucune version corrigée publiée')
    expect(fact('reach')!.textContent).toContain('Connecteur IA non activé')
    expect(fact('exploit')!.textContent).toContain('Probabilité d’exploitation : 20\u202F%')
    expect(fact('exploit')!.dataset.tone).toBe('warning')
  })

  it('évaluation en cours, projet sans envoi à l’IA, aucune évaluation', async () => {
    const dep = { ...props, vulnIds: ['CVE-2026-2'], package: { ecosystem: 'npm', name: 'x', version: null, fixed: ['2.0.0'] } }
    route('GET', '/api/ai/output', () => ({ enabled: true, opt_out: false, task: { id: 't2', status: 'running', output: null } }))
    await mountIn(KeyFacts, { props: dep })
    await settle()
    expect(fact('reach')!.textContent).toContain('Évaluation en cours')
    expect(fact('exploit')!.textContent).toContain('Aucun signal d’exploitation connu')
    resetApi()
    clearBody()
    route('GET', '/api/ai/output', () => ({ enabled: true, opt_out: true, task: null }))
    await mountIn(KeyFacts, { props: dep })
    await settle()
    expect(fact('reach')!.textContent).toContain('Projet « aucun envoi à l’IA »')
    resetApi()
    clearBody()
    route('GET', '/api/ai/output', () => ({ enabled: true, opt_out: false, task: null }))
    await mountIn(KeyFacts, { props: dep })
    await settle()
    expect(fact('reach')!.textContent).toContain('Évaluée après l’analyse')
  })

  it('correctif I4 : vérification, vérifié, refusé ; secret révoqué ; résultat sans repère particulier', async () => {
    const sast = { ...props, category: 'iac' }
    const cases: [unknown, string][] = [
      [{ remediation: null, task: { status: 'queued' } }, 'Correctif en cours de vérification'],
      [{ remediation: { state: 'verified', pr_number: null }, task: null }, 'Correctif vérifié disponible'],
      [{ remediation: { state: 'rejected', pr_number: null }, task: null }, 'Correctif proposé non retenu'],
      [{ remediation: null, task: null }, 'Voir la recommandation de l’outil'],
    ]
    for (const [view, text] of cases) {
      route('GET', `/api/findings/${ids[0]}/fix`, () => view)
      await mountIn(KeyFacts, { props: sast })
      await settle()
      expect(fact('fix')!.textContent).toContain(text)
      expect(fact('exploit')!.textContent).toContain('Sans objet')
      resetApi()
      clearBody()
    }
    const w = await mountIn(KeyFacts, { props: { ...props, category: 'secrets', secretType: 'aws', secretState: 'revoked' } })
    await settle()
    expect(fact('fix')!.textContent).toContain('Révoqué')
    expect(fact('fix')!.dataset.tone).toBe('success')
    await click(fact('fix')!)
    expect(w.emitted('jump')).toEqual([['secret']])
    expect(callsTo('GET', '/api/ai/output')).toHaveLength(0)
  })
})
