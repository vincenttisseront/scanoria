// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Recette éphémère (0.10, J14) dans la carte de déploiement : politique
// déclarée par une modale de la console avec accusé, avertissement http,
// retrait confirmé, étape « Recette et DAST » d'une release (en cours,
// favorable, défavorable avec la raison), lecteur sans action, anglais.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ProjectChain from '~/components/deploy/ProjectChain.vue'

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const base = '/api/deploy/projects/p1'
const dialog = () => document.body.querySelector('[role="dialog"]')!
const policy = { url_pattern: 'https://*.recette.exemple.test', owner: 'Équipe recette', attestation: 'Autorisé par la sécurité', ttl_minutes: 60, declared_by: 1, declared_at: '2026-11-29T10:00:00Z' }
const cd = (over: Record<string, unknown> = {}) => ({
  id: 't1', kind: 'cd-trigger', environment: 'recette', on_trigger: 'release', config: { provider: 'forge', workflow: 'recette.yml' }, credential_hint: null, auto_merge: false, enabled: true, ...over,
})
const release = (recette: unknown) => ({
  scan_id: 's1', tag: 'v1.2.0', commit_sha: 'b'.repeat(40), verdict: 'passed', report_status: null, reasons: [], attestations: [],
  deployments: [{ id: 'd1', kind: 'cd-trigger', environment: 'recette', status: 'succeeded', refused_reason: null, external_url: null, error: null }],
  recette,
})

describe('recette éphémère avant production', () => {
  it('déclaration : modale avec accusé, avertissement http, corps envoyé', async () => {
    let items = [cd()]
    route('GET', `${base}/chain`, () => ({ autonomous: false, pull_requests: [], releases: [] }))
    route('GET', `${base}/targets`, () => ({ items }))
    route('GET', `${base}/proposals`, () => ({ items: [] }))
    route('PUT', '/api/deploy/targets/t1/recette', (_e, body) => {
      items = [cd({ config: { provider: 'forge', workflow: 'recette.yml', recette: { ...policy, ...(body as object) } } })]
      return { recette: (items[0]!.config as { recette?: unknown }).recette }
    })
    const w = await mountIn(ProjectChain, { props: { projectId: 'p1', isAdmin: true } })
    await settle()
    await click(document.body.querySelector('[data-testid="deploy-recette-edit"]')!)
    expect(dialog().textContent).toContain('DAST passif')
    const vm = w.vm as unknown as { recetteDraft: Record<string, unknown> }
    vm.recetteDraft.url_pattern = `${['ht', 'tp'].join('')}://*.recette.exemple.test`
    await settle()
    expect(dialog().textContent).toContain('ne sera pas chiffré')
    Object.assign(vm.recetteDraft, { url_pattern: policy.url_pattern, owner: policy.owner, attestation: policy.attestation, ttl_minutes: 60 })
    await settle()
    expect(dialog().textContent).not.toContain('ne sera pas chiffré')
    const confirm = [...dialog().querySelectorAll('button')].find(b => b.textContent?.trim() === 'Enregistrer la recette')!
    expect(confirm.disabled).toBe(true)
    const boxes = () => [...dialog().querySelectorAll('[role="checkbox"]')]
    await click(boxes().at(-1)!)
    await click(confirm)
    expect(callsTo('PUT', '/api/deploy/targets/t1/recette')[0]!.body).toEqual({ url_pattern: policy.url_pattern, owner: policy.owner, attestation: policy.attestation, ttl_minutes: 60 })
    expect(bodyText()).toContain('Recette : https://*.recette.exemple.test')
    expect(bodyText()).toContain('Modifier la recette')
    expect(document.body.querySelector('[data-testid="deploy-recette-active-badge"]')).toBeNull()
  })

  it('DAST actif : avertissement, confirmation dédiée exigée, corps envoyé, badge', async () => {
    let items = [cd()]
    route('GET', `${base}/chain`, () => ({ autonomous: false, pull_requests: [], releases: [] }))
    route('GET', `${base}/targets`, () => ({ items }))
    route('GET', `${base}/proposals`, () => ({ items: [] }))
    route('PUT', '/api/deploy/targets/t1/recette', (_e, body) => {
      const { confirm_active: _c, ...rest } = body as Record<string, unknown>
      items = [cd({ config: { provider: 'forge', workflow: 'recette.yml', recette: { ...policy, ...rest } } })]
      return { recette: (items[0]!.config as { recette?: unknown }).recette }
    })
    const w = await mountIn(ProjectChain, { props: { projectId: 'p1', isAdmin: true } })
    await settle()
    await click(document.body.querySelector('[data-testid="deploy-recette-edit"]')!)
    const vm = w.vm as unknown as { recetteDraft: Record<string, unknown> }
    Object.assign(vm.recetteDraft, { url_pattern: policy.url_pattern, owner: policy.owner, attestation: policy.attestation, ttl_minutes: 60 })
    await settle()
    expect(dialog().querySelector('[data-testid="deploy-recette-active-warning"]')).toBeNull()
    // Première case de la modale : « DAST actif » (l'accusé de la modale vient en dernier).
    await click(dialog().querySelector('[role="checkbox"]')!)
    await settle()
    expect(dialog().textContent).toContain('sondes actives')
    expect(dialog().textContent).not.toContain('Mode passif')
    const confirm = () => [...dialog().querySelectorAll('button')].find(b => b.textContent?.trim() === 'Enregistrer la recette')!
    const boxes = () => [...dialog().querySelectorAll('[role="checkbox"]')]
    expect(boxes()).toHaveLength(3)
    await click(boxes().at(-1)!)
    await settle()
    expect(confirm().disabled).toBe(true)
    await click(boxes()[1]!)
    await settle()
    expect(confirm().disabled).toBe(false)
    await click(confirm())
    expect(callsTo('PUT', '/api/deploy/targets/t1/recette')[0]!.body).toEqual({ url_pattern: policy.url_pattern, owner: policy.owner, attestation: policy.attestation, ttl_minutes: 60, active: true, confirm_active: true })
    expect(bodyText()).toContain('DAST actif')
    expect(document.body.querySelector('[data-testid="deploy-recette-active-badge"]')).not.toBeNull()
  })

  it('retrait confirmé ; aucune recette proposée sur une cible GitOps ou de branche', async () => {
    let items: Record<string, unknown>[] = [cd({ config: { provider: 'forge', workflow: 'recette.yml', recette: policy } }), cd({ id: 't2', environment: 'dev', on_trigger: 'branch' }), cd({ id: 't3', kind: 'gitops-pr', environment: 'production' })]
    route('GET', `${base}/chain`, () => ({ autonomous: false, pull_requests: [], releases: [] }))
    route('GET', `${base}/targets`, () => ({ items }))
    route('GET', `${base}/proposals`, () => ({ items: [] }))
    route('DELETE', '/api/deploy/targets/t1/recette', () => {
      items = [cd()]
      return null
    })
    await mountIn(ProjectChain, { props: { projectId: 'p1', isAdmin: true } })
    await settle()
    expect(document.body.querySelectorAll('[data-testid="deploy-recette-edit"]')).toHaveLength(1)
    await click(button('Retirer la recette'))
    expect(dialog().textContent).toContain('sans recette ni DAST préalable')
    const remove = [...dialog().querySelectorAll('button')].filter(b => b.textContent?.trim() === 'Retirer la recette')
    await click(remove.at(-1)!)
    expect(callsTo('DELETE', '/api/deploy/targets/t1/recette')).toHaveLength(1)
    expect(document.body.querySelector('[data-testid="deploy-recette-badge"]')).toBeNull()
  })

  it('étape de release : en cours, favorable avec le DAST, défavorable avec la raison', async () => {
    route('GET', `${base}/chain`, () => ({
      autonomous: true, pull_requests: [],
      releases: [
        release({ state: 'pending', reason: null, target: null, dast: null }),
        { ...release({ state: 'passed', reason: null, target: { name: 'recette-x', url: 'https://pr-1.recette.exemple.test/', mode: 'passive', expires_at: null }, dast: { scan_id: 'dast1', number: 7, status: 'done', verdict: 'passed', findings: {} } }), scan_id: 's2' },
        { ...release({ state: 'failed', reason: 'dast-failed', target: null, dast: null }), scan_id: 's3' },
      ],
    }))
    route('GET', `${base}/targets`, () => ({ items: [cd({ config: { provider: 'forge', workflow: 'recette.yml', recette: policy } })] }))
    route('GET', `${base}/proposals`, () => ({ items: [] }))
    await mountIn(ProjectChain, { props: { projectId: 'p1', isAdmin: true } })
    await settle()
    const steps = [...document.body.querySelectorAll('[data-testid="deploy-recette"]')].map(e => e.textContent ?? '')
    expect(steps).toHaveLength(3)
    expect(steps[0]).toContain('en cours')
    expect(steps[1]).toContain('favorable')
    expect(steps[1]).toContain('https://pr-1.recette.exemple.test/')
    expect(document.body.querySelector('a[href="/scans/dast1"]')?.textContent).toContain('Analyse DAST n° 7')
    expect(steps[2]).toContain('DAST défavorable')
  })

  it('lecteur : badge visible, aucune action ; anglais', async () => {
    setUser('viewer')
    await setLocale('en')
    route('GET', `${base}/chain`, () => ({ autonomous: false, pull_requests: [], releases: [release({ state: 'failed', reason: 'timeout', target: null, dast: null })] }))
    route('GET', `${base}/targets`, () => ({ items: [cd({ config: { provider: 'forge', workflow: 'recette.yml', recette: policy } })] }))
    route('GET', `${base}/proposals`, () => ({ items: [] }))
    await mountIn(ProjectChain, { props: { projectId: 'p1', isAdmin: false } })
    await settle()
    expect(bodyText()).toContain('Test env: https://*.recette.exemple.test')
    expect(bodyText()).toContain('timed out')
    expect(document.body.querySelector('[data-testid="deploy-recette-edit"]')).toBeNull()
  })
})
