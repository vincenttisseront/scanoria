// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.9 (C) dans la console : panneau « Correctif proposé par IA » (I4) du
// détail d'un résultat et liste des remédiations du projet (H8, I4), en
// français et en anglais, avec indicateur d'attente (principe 7).

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, callsTo, clearBody, mountIn, resetApi, route, setLocale, setUser, settle } from './helpers'
import FixPanel from '~/components/findings/FixPanel.vue'
import ProjectPanel from '~/components/remediation/ProjectPanel.vue'

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  setUser('operator')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const FID = '11111111-1111-4111-8111-111111111111'
const PID = '22222222-2222-4222-8222-222222222222'
const DIFF = '--- a/app/run.py\n+++ b/app/run.py\n@@ -5 +5 @@\n-    os.system(cmd)\n+    subprocess.run([cmd])\n'
const rem = (patch: Record<string, unknown> = {}) => ({
  id: 'r1', state: 'verified', diff: DIFF, verification: { reason: 'verified', new_in_changed_files: [] }, pr_number: null, pr_url: null,
  error: null, model: 'modele:14b', model_digest: 'a'.repeat(64), summary: 'Appel sans shell.', ...patch,
})
function fixRoutes(view: unknown, ai = { enabled: true, opt_out: false }) {
  route('GET', `/api/findings/${FID}/fix`, () => view)
  route('GET', '/api/ai/output', () => ai)
}

describe('panneau du correctif (I4)', () => {
  it('connecteur IA inactif et aucun correctif : rien', async () => {
    fixRoutes({ remediation: null, task: null }, { enabled: false, opt_out: false })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.find('[data-testid="finding-fix"]').exists()).toBe(false)
  })

  it('projet « aucun envoi à l\'IA » : rien', async () => {
    fixRoutes({ remediation: null, task: null }, { enabled: true, opt_out: true })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.find('[data-testid="finding-fix"]').exists()).toBe(false)
  })

  it('demande d\'un correctif par un opérateur', async () => {
    fixRoutes({ remediation: null, task: null })
    route('POST', `/api/findings/${FID}/fix`, () => ({ task_id: 't1' }))
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    const ask = w.find('[data-testid="finding-fix-ask"]')
    expect(ask.text()).toContain('Proposer un correctif')
    await ask.trigger('click')
    await settle()
    expect(callsTo('POST', `/api/findings/${FID}/fix`)).toHaveLength(1)
  })

  it('lecteur : aucun bouton', async () => {
    setUser('viewer')
    fixRoutes({ remediation: null, task: null })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.find('[data-testid="finding-fix"]').exists()).toBe(true)
    expect(w.find('[data-testid="finding-fix-ask"]').exists()).toBe(false)
  })

  it('vérification en cours : indicateur d\'attente, pas de diff', async () => {
    fixRoutes({ remediation: rem({ state: 'verifying', diff: DIFF, verification: null }), task: { id: 't', status: 'done', error: null } })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.find('[data-testid="finding-fix-pending"]').text()).toContain('Vérification par le scanner')
    expect(w.find('[data-testid="finding-fix-diff"]').exists()).toBe(false)
  })

  it('modèle au travail : indicateur d\'attente', async () => {
    fixRoutes({ remediation: null, task: { id: 't', status: 'running', error: null } })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.find('[data-testid="finding-fix-pending"]').text()).toContain('Le modèle prépare')
  })

  it('vérifié : diff, mention IA avec le modèle et son empreinte, PR', async () => {
    fixRoutes({ remediation: rem({ state: 'open', pr_number: 7, pr_url: 'https://forge.exemple.test/equipe/app/pulls/7' }), task: null })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.find('[data-testid="finding-fix-state"]').text()).toContain('PR brouillon ouverte')
    expect(w.find('[data-testid="finding-fix-diff"]').text()).toContain('subprocess.run')
    expect(w.text()).toContain('Proposé par IA, modèle modele:14b (aaaaaaaaaaaa)')
    expect(w.text()).toContain('Ouvrir la PR')
    expect(w.find('[data-testid="finding-fix-ask"]').exists()).toBe(false)
  })

  it('refusé : raison, nouveaux résultats, nouvelle proposition possible', async () => {
    fixRoutes({ remediation: rem({ state: 'rejected', diff: DIFF, verification: { reason: 'new-findings', new_in_changed_files: [{ rule: 'B603', path: 'app/run.py', line: 5 }, { rule: 'B607', path: 'app/run.py', line: null }] } }), task: null })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.text()).toContain('nouveaux résultats')
    expect(w.text()).toContain('B603 · app/run.py:5')
    expect(w.text()).toContain('B607 · app/run.py')
    expect(w.find('[data-testid="finding-fix-diff"]').exists()).toBe(false)
    expect(w.find('[data-testid="finding-fix-ask"]').text()).toContain('Proposer à nouveau')
  })

  it('aucun correctif possible ou échec du modèle', async () => {
    fixRoutes({ remediation: null, task: { id: 't', status: 'skipped', error: null } })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.text()).toContain('Aucun correctif ne peut être proposé')
    expect(w.find('[data-testid="finding-fix-ask"]').exists()).toBe(false)
    resetApi()
    fixRoutes({ remediation: null, task: { id: 't', status: 'error', error: 'E_AI' } })
    const w2 = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w2.text()).toContain('La proposition a échoué')
  })

  it('demande refusée par l\'API : message, panneau intact', async () => {
    fixRoutes({ remediation: null, task: null })
    route('POST', `/api/findings/${FID}/fix`, () => apiFail(409, 'E_FIX_NOT_ELIGIBLE'))
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    await w.find('[data-testid="finding-fix-ask"]').trigger('click')
    await settle()
    expect(w.find('[data-testid="finding-fix"]').exists()).toBe(true)
  })

  it('anglais', async () => {
    await setLocale('en')
    fixRoutes({ remediation: rem(), task: null })
    const w = await mountIn(FixPanel, { props: { findingId: FID } })
    await settle()
    expect(w.text()).toContain('Fix proposed by AI')
    expect(w.text()).toContain('Proposed by AI, model modele:14b')
  })
})

describe('remédiations du projet (H8, I4)', () => {
  const items = [
    { id: 'a', source: 'renovate', state: 'open', finding_title: null, package: { name: 'minimist', from: '1.2.5', to: '1.2.8' }, pr_number: 5, pr_url: 'https://forge.exemple.test/equipe/app/pulls/5', error: null, updated_at: '2026-11-29T10:00:00Z' },
    { id: 'b', source: 'ai-fix', state: 'rejected', finding_title: 'Appel de shell', package: null, pr_number: null, pr_url: null, error: 'new-findings', updated_at: '2026-11-29T09:00:00Z' },
  ]

  it('liste, puis « Lancer Renovate maintenant »', async () => {
    route('GET', `/api/projects/${PID}/remediations`, () => ({ remediations: items }))
    route('POST', `/api/projects/${PID}/remediations/renovate`, () => ({ scan_id: 's1' }))
    const w = await mountIn(ProjectPanel, { props: { projectId: PID } })
    await settle()
    const rows = w.findAll('[data-testid="remediation-row"]')
    expect(rows).toHaveLength(2)
    expect(rows[0]!.text()).toContain('minimist 1.2.5 → 1.2.8')
    expect(rows[0]!.text()).toContain('PR 5')
    expect(rows[1]!.text()).toContain('Correctif IA')
    expect(rows[1]!.text()).toContain('Appel de shell')
    await w.find('[data-testid="remediation-run"]').trigger('click')
    await settle()
    expect(callsTo('POST', `/api/projects/${PID}/remediations/renovate`)).toHaveLength(1)
  })

  it('aucune remédiation ; lecteur sans bouton ; erreur de l\'API', async () => {
    setUser('viewer')
    route('GET', `/api/projects/${PID}/remediations`, () => ({ remediations: [] }))
    const w = await mountIn(ProjectPanel, { props: { projectId: PID } })
    await settle()
    expect(w.text()).toContain('Aucune PR de remédiation')
    expect(w.find('[data-testid="remediation-run"]').exists()).toBe(false)
    resetApi()
    setUser('operator')
    route('GET', `/api/projects/${PID}/remediations`, () => apiFail(500, 'E_INTERNAL'))
    route('POST', `/api/projects/${PID}/remediations/renovate`, () => apiFail(409, 'E_REMEDIATION_UNAVAILABLE'))
    const w2 = await mountIn(ProjectPanel, { props: { projectId: PID } })
    await settle()
    await w2.find('[data-testid="remediation-run"]').trigger('click')
    await settle()
    expect(w2.find('[data-testid="remediation-panel"]').exists()).toBe(true)
  })

  it('anglais', async () => {
    await setLocale('en')
    route('GET', `/api/projects/${PID}/remediations`, () => ({ remediations: items }))
    const w = await mountIn(ProjectPanel, { props: { projectId: PID } })
    await settle()
    expect(w.text()).toContain('Run Renovate now')
    expect(w.text()).toContain('AI fix')
  })
})
