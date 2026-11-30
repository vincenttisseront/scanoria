// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10 (1.0 chantier D) dans la console : page Supervision (jetons de portée
// metrics montrés une fois, révocation et accès par réseau confirmés par une
// modale, exemple Prometheus) et canaux Mattermost, Teams, Matrix et syslog de
// la page Notifications (corps envoyés, formulaire rouvert vierge).

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, callsTo, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import MonitoringPage from '~/pages/system/monitoring.vue'
import NotificationsAdmin from '~/pages/system/notifications.vue'
import NativeChannelFields from '~/components/notify/NativeChannelFields.vue'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
  toastAdd.mockClear()
})
afterEach(() => {
  resetApi()
  clearBody()
})

const live = { id: 't1', name: 'prometheus', prefix: 'scm_AbCd', created_at: '2026-11-29T10:00:00Z', expires_at: '2027-11-29T10:00:00Z', last_used_at: '2026-11-30T08:00:00Z', revoked_at: null }
const old = { id: 't2', name: 'ancien', prefix: 'scm_EfGh', created_at: '2026-01-01T10:00:00Z', expires_at: '2026-02-01T10:00:00Z', last_used_at: null, revoked_at: null }
const gone = { id: 't3', name: 'retiré', prefix: 'scm_IjKl', created_at: '2026-01-01T10:00:00Z', expires_at: null, last_used_at: null, revoked_at: '2026-06-01T10:00:00Z' }

function monitoringApi(allow = true) {
  const state = { allow }
  route('GET', '/api/system/monitoring', () => ({
    metrics_url: 'https://analyse.exemple.test/metrics',
    settings: { allow_admin_networks: state.allow },
    admin_networks: ['192.0.2.0/24'],
    tokens: [live, old, gone],
    prometheus_example: 'scrape_configs:\n  - job_name: scanoria\n',
  }))
  return state
}

interface MonitoringVm {
  form: { name: string, expires: string }
  create: () => Promise<void>
  shownToken: string | null
  askRevoke: (x: unknown) => void
  askNetworks: () => void
  runConfirm: () => Promise<void>
  confirmOpen: boolean
  confirmTitle: string
  copy: (s: string) => Promise<void>
  addOpen: boolean
}

describe('Système > Supervision', () => {
  it('adresse, réseaux, exemple Prometheus et jetons (actif, expiré, révoqué)', async () => {
    monitoringApi()
    await mountIn(MonitoringPage)
    await settle()
    const text = bodyText()
    expect(text).toContain('https://analyse.exemple.test/metrics')
    expect(text).toContain('192.0.2.0/24')
    expect(text).toContain('scm_AbCd')
    expect(text).toContain('ancien')
    expect(text).toContain('job_name: scanoria')
  })

  it('jeton créé et montré une seule fois ; expiration « jamais » envoyée comme null', async () => {
    monitoringApi()
    route('POST', '/api/system/monitoring/tokens', () => ({ token: 'scm_montre_une_seule_fois', id: 't9' }))
    const w = await mountIn(MonitoringPage)
    await settle()
    const vm = w.vm as unknown as MonitoringVm
    vm.addOpen = true
    await settle()
    Object.assign(vm.form, { name: ' collecte ', expires: 'never' })
    await vm.create()
    await settle()
    expect(callsTo('POST', '/api/system/monitoring/tokens')[0]!.body).toEqual({ name: 'collecte', expires_in_days: null })
    expect(vm.shownToken).toBe('scm_montre_une_seule_fois')
    expect(bodyText()).toContain('scm_montre_une_seule_fois')
    Object.assign(vm.form, { expires: '90' })
    await vm.create()
    expect(callsTo('POST', '/api/system/monitoring/tokens')[1]!.body).toEqual({ name: 'collecte', expires_in_days: 90 })
  })

  it('révocation et accès par réseau confirmés par une modale de la console', async () => {
    const state = monitoringApi(true)
    route('DELETE', '/api/system/monitoring/tokens/t1', () => ({ ok: true }))
    route('PATCH', '/api/system/monitoring', (_e, body) => {
      state.allow = (body as { allow_admin_networks: boolean }).allow_admin_networks
      return { ok: true }
    })
    const w = await mountIn(MonitoringPage)
    await settle()
    const vm = w.vm as unknown as MonitoringVm
    vm.askRevoke(live)
    await settle()
    expect(vm.confirmOpen).toBe(true)
    expect(vm.confirmTitle).toContain('prometheus')
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull()
    await vm.runConfirm()
    expect(callsTo('DELETE', '/api/system/monitoring/tokens/t1')).toHaveLength(1)
    vm.askNetworks()
    const offTitle = vm.confirmTitle
    await vm.runConfirm()
    await settle()
    expect(callsTo('PATCH', '/api/system/monitoring')[0]!.body).toEqual({ allow_admin_networks: false })
    vm.askNetworks()
    expect(vm.confirmTitle).not.toBe(offTitle)
    await vm.runConfirm()
    expect(callsTo('PATCH', '/api/system/monitoring')[1]!.body).toEqual({ allow_admin_networks: true })
  })

  it('erreurs signalées, copie réussie ou refusée', async () => {
    route('GET', '/api/system/monitoring', () => apiFail(500, 'E_INTERNAL'))
    route('POST', '/api/system/monitoring/tokens', () => apiFail(409, 'E_METRICS_TOKEN_LIMIT'))
    const w = await mountIn(MonitoringPage)
    await settle()
    const vm = w.vm as unknown as MonitoringVm
    await vm.create()
    vm.askNetworks()
    await vm.runConfirm()
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'error' }))
    const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('refusé'))
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    await vm.copy('x')
    await vm.copy('y')
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'success' }))
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'warning' }))
  })

  it('réservé aux administrateurs', async () => {
    setUser('operator')
    await mountIn(MonitoringPage)
    await settle()
    expect(callsTo('GET', '/api/system/monitoring')).toHaveLength(0)
  })
})

const channels = [
  { id: 'm1', kind: 'mattermost', name: 'Chat', config: { host: 'chat.exemple.test', channel: 'securite' }, enabled: true, last_error: null, secret: null, stats: { pending: 0, sent: 1, failed: 0, dead: 0 } },
  { id: 'x1', kind: 'matrix', name: 'Salon', config: { homeserver: 'https://matrix.exemple.test', room_id: '!salon:exemple.test' }, enabled: true, last_error: null, secret: null, stats: { pending: 0, sent: 0, failed: 0, dead: 0 } },
  { id: 'l1', kind: 'syslog', name: 'SIEM', config: { host: 'siem.exemple.test', port: null, transport: 'tls', facility: 'local0', audit: true }, enabled: true, last_error: null, secret: null, stats: { pending: 0, sent: 0, failed: 0, dead: 0 } },
  { id: 'l2', kind: 'syslog', name: 'SIEM UDP', config: { host: 'siem.exemple.test', port: 1514, transport: 'udp', facility: 'local3', audit: false }, enabled: true, last_error: null, secret: null, stats: { pending: 0, sent: 0, failed: 0, dead: 0 } },
]

function notifyApi() {
  route('GET', '/api/notifications/channels', () => ({ channels, personal_channel: null }))
  route('GET', '/api/notifications/subscriptions', () => ({ subscriptions: [] }))
  route('GET', '/api/notifications/deliveries', () => ({ deliveries: [] }))
  route('GET', '/api/projects', () => ({ items: [] }))
}

interface NotifyVm {
  form: Record<string, unknown>
  native: Record<string, unknown>
  save: () => Promise<void>
  openAdd: () => void
  addOpen: boolean
  canSave: boolean
  hasCa: boolean
}

describe('Notifications : canaux natifs et syslog (J10)', () => {
  it('cibles affichées : hôte, salon, transport et facilité', async () => {
    notifyApi()
    await mountIn(NotificationsAdmin)
    await settle()
    const text = bodyText()
    expect(text).toContain('chat.exemple.test')
    expect(text).toContain('!salon:exemple.test')
    expect(text).toContain('TLS siem.exemple.test:6514')
    expect(text).toContain('UDP siem.exemple.test:1514 · local3')
  })

  it('corps envoyés pour Mattermost, Teams, Matrix et syslog', async () => {
    notifyApi()
    route('POST', '/api/notifications/channels', () => ({ id: 'n1', secret: null }))
    const w = await mountIn(NotificationsAdmin)
    await settle()
    const vm = w.vm as unknown as NotifyVm
    vm.openAdd()
    await settle()

    Object.assign(vm.form, { kind: 'mattermost', name: 'Chat', ca_pem: '' })
    Object.assign(vm.native, { hook_url: ' https://chat.exemple.test/hooks/cle ', mm_channel: 'securite' })
    await settle()
    expect(vm.canSave).toBe(true)
    await vm.save()

    vm.openAdd()
    Object.assign(vm.form, { kind: 'teams', name: 'Teams' })
    Object.assign(vm.native, { hook_url: 'https://teams.exemple.test/workflows/cle', teams_format: 'text' })
    await vm.save()

    vm.openAdd()
    Object.assign(vm.form, { kind: 'matrix', name: 'Salon' })
    Object.assign(vm.native, { homeserver: 'https://matrix.exemple.test///', room_id: '!salon:exemple.test', matrix_token: 'jeton-de-test-long' })
    await settle()
    expect(vm.canSave).toBe(true)
    await vm.save()

    vm.openAdd()
    Object.assign(vm.form, { kind: 'syslog', name: 'SIEM' })
    Object.assign(vm.native, { sl_host: 'siem.exemple.test', sl_transport: 'udp', sl_allow_insecure: false, sl_severity: 'warning', sl_audit: true })
    await settle()
    expect(vm.canSave).toBe(false)
    expect(vm.hasCa).toBe(false)
    vm.native.sl_allow_insecure = true
    await settle()
    expect(vm.canSave).toBe(true)
    await vm.save()

    const bodies = callsTo('POST', '/api/notifications/channels').map(c => c.body as Record<string, unknown>)
    expect(bodies[0]).toMatchObject({ kind: 'mattermost', url: 'https://chat.exemple.test/hooks/cle', config: { channel: 'securite' } })
    expect(bodies[1]).toMatchObject({ kind: 'teams', config: { format: 'text' } })
    expect(bodies[2]).toMatchObject({ kind: 'matrix', token: 'jeton-de-test-long', config: { homeserver: 'https://matrix.exemple.test', room_id: '!salon:exemple.test' } })
    expect(bodies[3]).toMatchObject({ kind: 'syslog', config: { host: 'siem.exemple.test', transport: 'udp', allow_insecure: true, severity: 'warning', audit: true, ca_pem: null } })
  })

  it('formulaire rouvert vierge : jeton et URL saisis puis annulés effacés', async () => {
    notifyApi()
    const w = await mountIn(NotificationsAdmin)
    await settle()
    const vm = w.vm as unknown as NotifyVm
    vm.openAdd()
    Object.assign(vm.native, { matrix_token: 'a-ne-pas-garder', hook_url: 'https://chat.exemple.test/hooks/x' })
    vm.addOpen = false
    vm.openAdd()
    expect(vm.native.matrix_token).toBe('')
    expect(vm.native.hook_url).toBe('')
  })
})

describe('champs des canaux natifs', () => {
  for (const kind of ['mattermost', 'teams', 'matrix', 'syslog']) {
    it(`champs affichés pour ${kind}`, async () => {
      const model = { hook_url: '', mm_channel: '', teams_format: 'adaptive-card', homeserver: '', room_id: '', matrix_token: '', sl_host: '', sl_port: null, sl_transport: 'tcp', sl_allow_insecure: false, sl_facility: 'local0', sl_severity: 'auto', sl_audit: false }
      const w = await mountIn(NativeChannelFields, { props: { kind, modelValue: model } })
      await settle()
      const html = w.html()
      if (kind === 'teams') expect(html).toContain('teams.exemple.test')
      if (kind === 'mattermost') expect(html).toContain('chat.exemple.test')
      if (kind === 'matrix') expect(html).toContain('!salon:exemple.test')
      if (kind === 'syslog') expect(html).toContain('siem.exemple.test')
    })
  }
})
