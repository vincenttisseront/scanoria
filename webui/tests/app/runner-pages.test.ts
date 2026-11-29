// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Runners CI et kit développeur dans la console (0.9, chantier D) :
// enregistrements d'un module runner (état, refus, adresses, jobs), note de
// facturation GitHub acceptée dans une modale avec accusé, enregistrement
// (jeton vidé après envoi), retrait confirmé, suivi d'un enregistrement en
// attente ; modale du kit développeur (téléchargement, trois commandes), anglais.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import RunnerRegistrations from '~/components/RunnerRegistrations.vue'
import DevkitModal from '~/components/DevkitModal.vue'

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
})
afterEach(() => {
  vi.useRealTimers()
  resetApi()
  clearBody()
})

// Jeton de test tiré à l'exécution (aucun motif de secret dans le dépôt).
const TOKEN = `scn_${(crypto.randomUUID() + crypto.randomUUID()).replaceAll('-', '').slice(0, 40)}`
const dialog = () => document.body.querySelector('[role="dialog"]')!
const inDialog = (label: string) => [...dialog().querySelectorAll('button')].find(b => b.textContent?.trim() === label)!

function reg(over: Record<string, unknown> = {}) {
  return {
    id: 'r1', module_id: 'github-runner', forge_id: 'f1', forge_name: 'github', forge_kind: 'github', scope: 'equipe/app', labels: ['scanoria'],
    status: 'registered', refused_reason: null, error: null, created_at: '2026-11-29T08:00:00Z', registered_at: '2026-11-29T08:01:00Z',
    active: true, addresses: ['192.0.2.10'], request: null, ...over,
  }
}
const billing = (accepted: boolean) => ({
  version: '2026-11-29', sources: ['https://docs.github.com/en/actions/concepts/billing-and-usage'], accepted, accepted_version: accepted ? '2026-11-29' : null,
  accepted_by: accepted ? 'admin' : null, accepted_at: accepted ? '2026-11-29T09:00:00Z' : null,
})

describe('enregistrements d’un runner', () => {
  it('GitHub : facturation acceptée par modale avec accusé, puis enregistrement, jeton vidé', async () => {
    let accepted = false
    let items: ReturnType<typeof reg>[] = [reg({ id: 'r0', scope: 'equipe/public', status: 'refused', refused_reason: 'public-repository', active: null, addresses: [], registered_at: null })]
    route('GET', '/api/runners', () => ({ registrations: items, github_billing: billing(accepted) }))
    route('GET', '/api/forges', () => ({ items: [{ id: 'f1', name: 'github', kind: 'github' }, { id: 'f2', name: 'interne', kind: 'forgejo' }] }))
    route('POST', '/api/runners/billing', () => {
      accepted = true
      return { github_billing: { version: '2026-11-29', accepted: true, by: 'admin', at: '2026-11-29T09:00:00Z' } }
    })
    route('POST', '/api/runners', () => {
      items = [...items, reg({ id: 'r2', scope: 'equipe/app', status: 'registered' })]
      return { registration: items.at(-1), request_id: 'q1' }
    })
    const w = await mountIn(RunnerRegistrations, { props: { moduleId: 'github-runner', forge: 'github', admin: true } })
    await settle()
    expect(callsTo('GET', '/api/runners')[0]!.query).toEqual({ module: 'github-runner' })
    expect(bodyText()).toContain('Refusé : dépôt public')
    expect(bodyText()).toContain('Facturation GitHub à vérifier')
    expect(button('Enregistrer le runner').disabled).toBe(true)

    await click(button('Lire la note'))
    expect(dialog().textContent).toContain('Sources')
    expect(dialog().querySelector('a[href="https://docs.github.com/en/actions/concepts/billing-and-usage"]')?.getAttribute('rel')).toContain('noopener')
    expect(inDialog('Accepter').disabled).toBe(true)
    await click(dialog().querySelector('[role="checkbox"]')!)
    await click(inDialog('Accepter'))
    expect(callsTo('POST', '/api/runners/billing')[0]!.body).toEqual({ version: '2026-11-29', accept: true })
    expect(bodyText()).toContain('Note de facturation du 2026-11-29 acceptée')

    const vm = w.vm as unknown as { form: Record<string, string> }
    vm.form.scope = ' equipe/app '
    vm.form.labels = 'scanoria, linux'
    vm.form.token = TOKEN
    await settle()
    await click(button('Enregistrer le runner'))
    expect(callsTo('POST', '/api/runners')[0]!.body).toEqual({
      module_id: 'github-runner', forge_id: 'f1', scope: 'equipe/app', labels: ['scanoria', 'linux'], token: TOKEN,
    })
    expect(vm.form.token).toBe('')
    expect(bodyText()).toContain('Adresses autorisées : 192.0.2.10')
    expect(bodyText()).toContain('actif')
  })

  it('Forgejo : refus du serveur signalé, enregistrement en attente suivi, jobs, retrait confirmé', async () => {
    let items = [reg({ module_id: 'forgejo-runner', forge_kind: 'forgejo', forge_name: 'interne', forge_id: 'f2', status: 'pending', active: null, addresses: [], request: { id: 'q', status: 'running', code: null } })]
    let fail = true
    route('GET', '/api/runners', () => ({ registrations: items, github_billing: billing(false) }))
    route('GET', '/api/forges', () => ({ items: [{ id: 'f2', name: 'interne', kind: 'forgejo' }] }))
    route('POST', '/api/runners', () => {
      if (fail) apiFail(409, 'E_EXISTS')
      return { registration: reg({ id: 'r3', status: 'refused', refused_reason: 'forge-unreachable' }), request_id: null }
    })
    route('GET', '/api/runners/r1/jobs', () => ({ jobs: [{ id: '7', name: 'ci', status: 'success', url: 'https://forge.exemple.test/equipe/app/actions/runs/7', created_at: '2026-11-29T08:00:00Z' }], error: null }))
    route('DELETE', '/api/runners/r1', () => {
      items = []
      return { registration: reg({ status: 'removed' }), request_id: 'q2' }
    })
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const w = await mountIn(RunnerRegistrations, { props: { moduleId: 'forgejo-runner', forge: 'forgejo', admin: true } })
    await settle()
    expect(bodyText()).toContain('Enregistrement en cours')
    expect(bodyText()).not.toContain('Facturation GitHub')
    expect(document.body.querySelector('[data-runners] .animate-spin')).not.toBeNull()
    items = [reg({ module_id: 'forgejo-runner', forge_kind: 'forgejo', forge_name: 'interne', forge_id: 'f2' })]
    await vi.advanceTimersByTimeAsync(3100)
    await settle()
    expect(callsTo('GET', '/api/runners').length).toBeGreaterThan(1)
    expect(bodyText()).toContain('enregistré')

    const vm = w.vm as unknown as { form: Record<string, string> }
    vm.form.scope = 'equipe/autre'
    await settle()
    await click(button('Enregistrer le runner'))
    expect(callsTo('POST', '/api/runners')[0]!.body).toEqual({ module_id: 'forgejo-runner', forge_id: 'f2', scope: 'equipe/autre', labels: ['scanoria'] })
    expect(bodyText()).toContain('Cet élément existe déjà')
    fail = false
    await click(button('Enregistrer le runner'))
    expect(bodyText()).toContain('Refusé : la forge ne répond pas')

    await click(button('Jobs récents'))
    expect(document.body.querySelector('a[href="https://forge.exemple.test/equipe/app/actions/runs/7"]')).not.toBeNull()

    await click(button('Retirer'))
    expect(dialog().textContent).toContain('equipe/app')
    expect(callsTo('DELETE', '/api/runners/r1')).toHaveLength(0)
    await click(inDialog('Retirer'))
    expect(callsTo('DELETE', '/api/runners/r1')).toHaveLength(1)
    expect(bodyText()).toContain('Aucun enregistrement')
  })

  it('lecteur : rien n’est chargé (liste réservée aux administrateurs), aucune action', async () => {
    await mountIn(RunnerRegistrations, { props: { moduleId: 'github-runner', forge: 'github', admin: false } })
    await settle()
    expect(callsTo('GET', '/api/runners')).toHaveLength(0)
    expect(bodyText()).toContain('gérés par un administrateur')
    expect(document.body.querySelector('[data-runner-form]')).toBeNull()
    expect(document.body.querySelector('[data-runner-billing-review]')).toBeNull()
    expect(document.body.querySelector('[data-runner-remove]')).toBeNull()
  })

  it('erreurs affichées : enregistrement en erreur, jobs illisibles', async () => {
    route('GET', '/api/runners', () => ({ registrations: [reg({ status: 'error', error: 'E_RUNNER_REGISTER: détail' }), reg({ id: 'r9', status: 'registered' })], github_billing: billing(true) }))
    route('GET', '/api/forges', () => ({ items: [] }))
    route('GET', '/api/runners/r9/jobs', () => ({ jobs: [], error: 'E_FORGE_AUTH' }))
    await mountIn(RunnerRegistrations, { props: { moduleId: 'github-runner', forge: 'github', admin: true } })
    await settle()
    expect(bodyText()).toContain('E_RUNNER_REGISTER: détail')
    await click(document.body.querySelectorAll<HTMLButtonElement>('button')[[...document.body.querySelectorAll('button')].findLastIndex(b => b.textContent?.trim() === 'Jobs récents')]!)
    expect(bodyText()).toContain('Jobs récents illisibles')
  })

  it('chargement en échec, anglais', async () => {
    await setLocale('en')
    route('GET', '/api/runners', () => apiFail(403, 'E_FORBIDDEN'))
    route('GET', '/api/forges', () => ({ items: [] }))
    await mountIn(RunnerRegistrations, { props: { moduleId: 'forgejo-runner', forge: 'forgejo', admin: true } })
    await settle()
    expect(bodyText()).toContain('Runner registrations')
    expect(document.body.querySelector('[data-runners] [role="alert"], [data-runners] .text-error, [data-runners]')).not.toBeNull()
  })
})

describe('kit développeur', () => {
  it('modale : téléchargement réel avec indicateur d’attente, trois commandes, aucun secret', async () => {
    let release: (v: string) => void = () => {}
    route('GET', '/api/projects/p1/devkit', () => new Promise<string>((resolve) => {
      release = resolve
    }))
    const created: string[] = []
    const origCreate = URL.createObjectURL
    URL.createObjectURL = (b: Blob) => {
      created.push(b.type)
      return 'blob:kit'
    }
    const origRevoke = URL.revokeObjectURL
    URL.revokeObjectURL = () => {}
    // Le clic du lien de téléchargement naviguerait le document de test.
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    await mountIn(DevkitModal, { props: { projectId: 'p1', open: true } })
    await settle()
    expect(dialog().textContent).toContain('Kit développeur du projet')
    expect(dialog().querySelectorAll('pre')).toHaveLength(3)
    expect(dialog().textContent).toContain('git config core.hooksPath .scanoria/hooks')
    expect(dialog().textContent).toContain('aucun secret')
    const btn = dialog().querySelector<HTMLButtonElement>('[data-devkit-download]')!
    btn.click()
    await settle()
    expect(callsTo('GET', '/api/projects/p1/devkit')).toHaveLength(1)
    expect(dialog().querySelector('[data-devkit-download] .animate-spin, [data-devkit-download][disabled]')).not.toBeNull()
    release('#!/bin/sh\n')
    await settle()
    expect(created).toHaveLength(1)
    expect(clickSpy).toHaveBeenCalledTimes(1)
    clickSpy.mockRestore()
    URL.revokeObjectURL = origRevoke
    expect(dialog().querySelector('[data-devkit-download][disabled]')).toBeNull()
    URL.createObjectURL = origCreate
  })

  it('téléchargement en échec : message affiché', async () => {
    route('GET', '/api/projects/p1/devkit', () => apiFail(403, 'E_FORBIDDEN'))
    await mountIn(DevkitModal, { props: { projectId: 'p1', open: true } })
    await settle()
    await click(dialog().querySelector<HTMLButtonElement>('[data-devkit-download]')!)
    await settle()
    expect(dialog().querySelector('[role="alert"]')).not.toBeNull()
  })

  it('anglais', async () => {
    await setLocale('en')
    await mountIn(DevkitModal, { props: { projectId: 'p1', open: true } })
    await settle()
    expect(dialog().textContent).toContain('Project developer kit')
    expect(dialog().textContent).toContain('Download scanoria-devkit.sh')
  })
})
