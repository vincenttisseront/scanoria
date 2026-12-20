// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10, I20 (0.9 chantier A) dans la console : Système > Notifications
// (canaux, secret montré une fois, essai, désactivation, suppression et
// renouvellement confirmés par une modale, abonnements, historique), Mes
// notifications (bornées par le rôle) et Rapports (liste, téléchargement,
// production à la demande par un administrateur).

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import NotificationsAdmin from '~/pages/system/notifications.vue'
import MyNotifications from '~/pages/notifications.vue'
import ReportsPage from '~/pages/reports/index.vue'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
  toastAdd.mockClear()
})
afterEach(() => {
  vi.useRealTimers()
  resetApi()
  clearBody()
})

const smtp = { id: 'c1', kind: 'smtp', name: 'Courriel', config: { host: 'smtp.exemple.test', port: 587, security: 'starttls' }, enabled: true, last_error: null, secret: null, stats: { pending: 1, sent: 4, failed: 0, dead: 0 } }
const hook = { id: 'c2', kind: 'webhook', name: 'Webhook', config: { url: 'https://hooks.exemple.test/x' }, enabled: false, last_error: 'receiver answered HTTP 500', secret: { hint: 'whsec_…abcd', rotated_at: null }, stats: { pending: 0, sent: 0, failed: 1, dead: 2 } }

function adminApi() {
  route('GET', '/api/notifications/channels', () => ({ channels: [smtp, hook], personal_channel: { id: 'c1', name: 'Courriel' } }))
  route('GET', '/api/notifications/subscriptions', () => ({
    subscriptions: [{ id: 's1', channel_id: 'c1', channel_name: 'Courriel', event: 'appliance.alert', project_id: null, project_name: null, user_id: 1, username: 'admin' }],
  }))
  route('GET', '/api/notifications/deliveries', () => ({
    deliveries: [{ id: 'd1', channel_name: 'Webhook', event: 'scan.failed', username: null, status: 'dead', attempts: 20, error: 'receiver answered HTTP 500', created_at: '2026-11-28T10:00:00Z', sent_at: null }],
  }))
  route('GET', '/api/projects', () => ({ items: [{ id: 'p1', name: 'Portail' }] }))
}

interface AdminVm {
  form: Record<string, unknown>
  save: () => Promise<void>
  shownSecret: string | null
  test: (c: unknown) => Promise<void>
  ask: (a: string, c: unknown) => void
  runConfirm: () => Promise<void>
  dialogOpen: boolean
  sub: { channel_id: string, project_id: string, events: string[] }
  subscribe: () => Promise<void>
  unsubscribe: (s: unknown) => Promise<void>
}

describe('Système > Notifications', () => {
  it('canaux, abonnements et historique affichés ; décision automatique expliquée', async () => {
    adminApi()
    await mountIn(NotificationsAdmin)
    await settle()
    const text = bodyText()
    expect(text).toContain('Courriel')
    expect(text).toContain('smtp.exemple.test:587')
    expect(text).toContain('https://hooks.exemple.test/x')
    expect(text).toContain('receiver answered HTTP 500')
    expect(text).toContain('Courriel')
    expect(document.body.querySelectorAll('[data-testid="notify-channel"]')).toHaveLength(2)
  })

  it('nouveau canal SMTP et webhook (secret montré une fois), clair sans identifiant', async () => {
    adminApi()
    route('POST', '/api/notifications/channels', (_e, body) => ((body as { kind: string }).kind === 'webhook' ? { id: 'c3', secret: 'whsec_montre_une_fois' } : { id: 'c4', secret: null }))
    const w = await mountIn(NotificationsAdmin)
    await settle()
    const vm = w.vm as unknown as AdminVm
    Object.assign(vm.form, { kind: 'smtp', name: 'Relais', host: 'smtp.exemple.test', from: 'scanoria@exemple.test', to: 'a@exemple.test, b@exemple.test', security: 'none', allow_insecure: true, username: 'u', password: 'x' })
    await vm.save()
    await settle()
    const sent = callsTo('POST', '/api/notifications/channels')[0]!.body as { config: Record<string, unknown> }
    expect(sent.config).toMatchObject({ security: 'none', allow_insecure: true, username: null, to: ['a@exemple.test', 'b@exemple.test'] })
    expect(vm.shownSecret).toBeNull()
    Object.assign(vm.form, { kind: 'webhook', name: 'Hook', url: 'https://hooks.exemple.test/y', ca_pem: '' })
    await vm.save()
    await settle()
    expect(vm.shownSecret).toBe('whsec_montre_une_fois')
    expect(bodyText()).toContain('whsec_montre_une_fois')
  })

  it('essai : réussite et échec signalés', async () => {
    adminApi()
    let ok = true
    route('POST', '/api/notifications/channels/c1/test', () => ({ ok, error: ok ? null : 'E_SMTP_SEND' }))
    const w = await mountIn(NotificationsAdmin)
    await settle()
    const vm = w.vm as unknown as AdminVm
    await vm.test(smtp)
    ok = false
    await vm.test(smtp)
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'success' }))
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'error' }))
  })

  it('activation, renouvellement du secret et suppression confirmés par une modale', async () => {
    adminApi()
    route('PATCH', '/api/notifications/channels/c2', (_e, body) => ((body as { rotate_secret?: boolean }).rotate_secret ? { secret: 'whsec_nouveau' } : { secret: null }))
    route('DELETE', '/api/notifications/channels/c2', () => ({ ok: true }))
    const w = await mountIn(NotificationsAdmin)
    await settle()
    const vm = w.vm as unknown as AdminVm
    vm.ask('toggle', hook)
    await settle()
    expect(vm.dialogOpen).toBe(true)
    await vm.runConfirm()
    vm.ask('rotate', hook)
    await vm.runConfirm()
    expect(vm.shownSecret).toBe('whsec_nouveau')
    vm.ask('delete', hook)
    await settle()
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull()
    await vm.runConfirm()
    const patches = callsTo('PATCH', '/api/notifications/channels/c2').map(c => c.body)
    expect(patches).toEqual([{ enabled: true }, { rotate_secret: true }])
    expect(callsTo('DELETE', '/api/notifications/channels/c2')).toHaveLength(1)
  })

  it('abonnement et désabonnement ; erreur expliquée', async () => {
    adminApi()
    route('POST', '/api/notifications/subscriptions', () => ({ created: 2 }))
    route('DELETE', '/api/notifications/subscriptions/s1', () => apiFail(404, 'E_NOT_FOUND'))
    const w = await mountIn(NotificationsAdmin)
    await settle()
    const vm = w.vm as unknown as AdminVm
    Object.assign(vm.sub, { channel_id: 'c2', project_id: 'p1', events: ['scan.failed', 'gate.blocked'] })
    await vm.subscribe()
    expect(callsTo('POST', '/api/notifications/subscriptions')[0]!.body).toEqual({ channel_id: 'c2', events: ['scan.failed', 'gate.blocked'], project_id: 'p1' })
    await vm.unsubscribe({ id: 's1' })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'error' }))
  })

  it('réservé aux administrateurs', async () => {
    setUser('operator')
    await mountIn(NotificationsAdmin)
    await settle()
    expect(callsTo('GET', '/api/notifications/channels')).toHaveLength(0)
  })
})

describe('Mes notifications', () => {
  const me = (over: Record<string, unknown> = {}) => ({
    channel: { id: 'c1', name: 'Courriel' }, email: 'moi@exemple.test', events: ['scan.failed', 'secret.new'],
    subscriptions: [{ id: 's9', event: 'scan.failed', project_id: null, project_name: null }], ...over,
  })

  it('abonnement personnel et retrait', async () => {
    setUser('viewer')
    route('GET', '/api/notifications/me', () => me())
    route('GET', '/api/projects', () => ({ items: [{ id: 'p1', name: 'Portail' }] }))
    route('POST', '/api/notifications/me', () => ({ created: 1 }))
    route('DELETE', '/api/notifications/subscriptions/s9', () => ({ ok: true }))
    const w = await mountIn(MyNotifications)
    await settle()
    expect(bodyText()).toContain('moi@exemple.test')
    const vm = w.vm as unknown as { form: { project_id: string, events: string[] }, subscribe: () => Promise<void>, remove: (s: unknown) => Promise<void> }
    Object.assign(vm.form, { project_id: 'p1', events: ['secret.new'] })
    await vm.subscribe()
    expect(callsTo('POST', '/api/notifications/me')[0]!.body).toEqual({ events: ['secret.new'], project_id: 'p1', scope: 'all' })
    await vm.remove({ id: 's9' })
    expect(callsTo('DELETE', '/api/notifications/subscriptions/s9')).toHaveLength(1)
  })

  it('W17 : portée « ce qui me touche », événements limités, abonnement marqué', async () => {
    setUser('viewer')
    route('GET', '/api/notifications/me', () => me({
      events: ['scan.failed', 'veille.alert'], mine_events: ['veille.alert'],
      subscriptions: [{ id: 's7', event: 'veille.alert', project_id: null, project_name: null, scope: 'mine' }],
    }))
    route('GET', '/api/projects', () => ({ items: [] }))
    route('POST', '/api/notifications/me', () => ({ created: 1 }))
    const w = await mountIn(MyNotifications)
    await settle()
    expect(document.body.querySelector('[data-testid="notify-me-scope"]')).not.toBeNull()
    expect(bodyText()).toMatch(/Alerte de veille [^·]*· [^·]+ · ce qui me touche/)
    const vm = w.vm as unknown as { form: { scope: string, events: string[] }, eventItems: { value: string }[], subscribe: () => Promise<void> }
    vm.form.events = ['scan.failed']
    vm.form.scope = 'mine'
    await settle()
    // Un événement sans public quitte la sélection quand la portée devient « mine ».
    expect(vm.form.events).toEqual([])
    expect(vm.eventItems.map(e => e.value)).toEqual(['veille.alert'])
    vm.form.events = ['veille.alert']
    await vm.subscribe()
    expect(callsTo('POST', '/api/notifications/me')[0]!.body).toEqual({ events: ['veille.alert'], project_id: null, scope: 'mine' })
  })

  it('sans canal ou sans adresse : expliqué, aucun formulaire', async () => {
    route('GET', '/api/notifications/me', () => me({ channel: null }))
    route('GET', '/api/projects', () => ({ items: [] }))
    await mountIn(MyNotifications)
    await settle()
    expect(document.body.querySelector('[data-testid="notify-me-subscribe"]')).toBeNull()
    resetApi()
    clearBody()
    route('GET', '/api/notifications/me', () => me({ email: null }))
    route('GET', '/api/projects', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(MyNotifications)
    await settle()
    expect(toastAdd).toHaveBeenCalled()
  })
})

describe('Rapports', () => {
  const report = (over: Record<string, unknown> = {}) => ({
    id: 'r1', period: '2026-10-01', project_id: null, project_name: null, status: 'done', pdf_size: 1200, error: null, ai_commented: true,
    summary: { new: 3, fixed: 2, open: 10, open_critical: 1 }, ...over,
  })

  it('liste, téléchargement, badge IA, production à la demande', async () => {
    route('GET', '/api/reports/monthly', () => ({ reports: [report(), report({ id: 'r2', status: 'error', error: 'disk full', ai_commented: false, summary: null, project_name: 'Portail' })] }))
    route('GET', '/api/projects', () => ({ items: [{ id: 'p1', name: 'Portail' }] }))
    route('POST', '/api/reports/monthly', () => ({ id: 'r3' }))
    const w = await mountIn(ReportsPage)
    await settle()
    expect(document.body.querySelector('a[href="/api/reports/monthly/r1/pdf"]')).not.toBeNull()
    expect(bodyText()).toContain('disk full')
    await click(button('Produire à nouveau'))
    await settle()
    const vm = w.vm as unknown as { gen: { period: string, project_id: string }, generate: () => Promise<void> }
    vm.gen.project_id = 'p1'
    await vm.generate()
    expect(callsTo('POST', '/api/reports/monthly')[0]!.body).toMatchObject({ project_id: 'p1' })
  })

  it('rapport en cours : la liste se met à jour seule ; lecteur sans bouton', async () => {
    setUser('viewer')
    vi.useFakeTimers({ shouldAdvanceTime: true })
    route('GET', '/api/reports/monthly', () => ({ reports: [report({ status: 'pending', summary: null })] }))
    await mountIn(ReportsPage)
    await settle()
    await vi.advanceTimersByTimeAsync(10_100)
    await settle()
    expect(callsTo('GET', '/api/reports/monthly').length).toBeGreaterThan(1)
    expect(callsTo('GET', '/api/projects')).toHaveLength(0)
  })
})
