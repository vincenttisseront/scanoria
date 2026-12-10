// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Sauvegardes globales (1.0, chantier C) : page Sauvegardes (santé, clé,
// destinations, historique, actions avec indicateur d'attente, restauration
// confirmée dans une modale avec case à cocher, suppression confirmée), modale
// de destination (champs selon le type, secret jamais prérempli), modale de
// clé (affichée une fois, confirmation par les derniers caractères, reprise)
// et bandeau du tableau de bord.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createError } from 'h3'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, button, buttons, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import BackupsPage from '~/pages/backups.vue'
import DestinationModal from '~/components/backup/DestinationModal.vue'
import KeyModal from '~/components/backup/KeyModal.vue'
import BackupBanner from '~/components/backup/Banner.vue'
import type { BackupDestination, BackupOverview, BackupRun } from '#shared/backups'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  toastAdd.mockReset()
})
afterEach(() => {
  resetApi()
  clearBody()
})

const D1 = '3c9d2e1f-7a6b-4c5d-8e9f-0a1b2c3d4e5f'
const D2 = '4d0e3f2a-8b7c-4d6e-9f0a-1b2c3d4e5f60'
const R1 = '5e1f4a3b-9c8d-4e7f-8a1b-2c3d4e5f6071'
const R2 = '6f2a5b4c-0d9e-4f8a-9b2c-3d4e5f607182'
// Fabriquée à l'exécution : 43 caractères base64url.
const KEY = `${'k'.repeat(37)}Ab12Cd`

const local: BackupDestination = {
  id: D1, name: 'local', kind: 'local', config: {}, credential: null, retention_days: 30, retention_count: 7, enabled: true,
  last_test_at: '2026-11-29T08:00:00Z', last_error: null, created_at: '2026-11-29T08:00:00Z',
  last_success_at: '2026-11-30T01:20:00Z', last_restore_test_at: null, request: null,
}
const smb: BackupDestination = {
  ...local, id: D2, name: 'nas', kind: 'smb', config: { host: 'nas.exemple.test', share: 'scanoria', path: 'appliance', version: '3.1.1' },
  credential: { username: 'svc-backup', hint: '…9f3e' }, last_error: 'E_BACKUP_MOUNT: mount failed', last_success_at: null,
  request: null,
}
const ok: BackupRun = {
  id: R1, destination_id: D1, destination_name: 'local', trigger: 'schedule', status: 'succeeded', started_at: '2026-11-30T01:15:00Z',
  finished_at: '2026-11-30T01:20:00Z', size_bytes: 52_428_800, sha256: 'a'.repeat(64), error: null, restore_tested_at: null,
  created_by: null, created_at: '2026-11-30T01:15:00Z', request: null,
  contents: { appliance_version: '1.0.0', modules: [{ id: 'sonarqube', version: '26.1.0' }], imported: true, same_key: false },
}
const failed: BackupRun = {
  ...ok, id: R2, destination_id: D2, destination_name: 'nas', trigger: 'manual', status: 'failed', size_bytes: null, sha256: null,
  error: 'E_BACKUP_MOUNT: mount failed', contents: null,
}
function overview(patch: Partial<BackupOverview> = {}): BackupOverview {
  return {
    key: { state: 'confirmed', fingerprint: '0123456789abcdef0123456789abcdef', created_at: '2026-11-29T08:00:00Z' },
    settings: { external: false },
    destinations: [local, smb],
    runs: [ok, failed],
    health: { state: 'failed', last_success_at: '2026-11-30T01:20:00Z', last_restore_test_at: null, failed: ['nas'] },
    schedule: { time: '01:15', restore_test_days: 30 },
    ...patch,
  }
}
const refused = (reason: string) => () => {
  throw createError({ statusCode: 409, statusMessage: 'E_PRECONDITION', data: { code: 'E_PRECONDITION', reason } })
}
function input(sel: string, value: string) {
  const el = document.body.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[${sel}] input, input[${sel}], [${sel}] textarea, textarea[${sel}]`)!
  el.value = value
  el.dispatchEvent(new Event('input'))
}
const errors = () => toastAdd.mock.calls.filter(([a]) => a.color === 'error')

describe('Sauvegardes', () => {
  it('affiche santé, clé, destinations et historique, sans aucun secret', async () => {
    setUser('admin')
    route('GET', '/api/backups', () => overview())
    await mountIn(BackupsPage)
    await settle()
    const text = bodyText()
    expect(document.body.querySelector('[data-backup-health="failed"]')).not.toBeNull()
    expect(text).toContain('La dernière sauvegarde a échoué : nas.')
    expect(text).toContain('01:23:45:67')
    expect(text).toContain('//nas.exemple.test/scanoria/appliance')
    expect(text).toContain('svc-backup')
    expect(text).toContain('Montage du partage impossible')
    expect(text).toContain('50 MB')
    expect(text).toContain('retrouvée sur la destination')
    expect(text).toContain('autre clé')
    expect(text).toContain('1 modules')
    expect(document.body.querySelectorAll('[data-backup-destination]')).toHaveLength(2)
    expect(document.body.querySelectorAll('[data-backup-history-row]')).toHaveLength(2)
    // Seule une sauvegarde réussie se vérifie ou se restaure.
    expect(document.body.querySelectorAll('[data-backup-verify]')).toHaveLength(1)
    expect(document.body.querySelector('[data-backup-key-confirm]')).toBeNull()
  })

  it('aucune destination, puis erreur de chargement', async () => {
    setUser('admin')
    route('GET', '/api/backups', () => overview({ destinations: [], runs: [], key: { state: 'none', fingerprint: null, created_at: null },
      health: { state: 'none', last_success_at: null, last_restore_test_at: null, failed: [] } }))
    await mountIn(BackupsPage)
    await settle()
    expect(document.body.querySelector('[data-backup-no-destination]')).not.toBeNull()
    expect(document.body.querySelector('[data-backup-now]')).toBeNull()
    expect(bodyText()).toContain('Aucune destination de sauvegarde')
    resetApi()
    clearBody()
    route('GET', '/api/backups', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(BackupsPage)
    await settle()
    expect(document.body.querySelector('[data-backup-key-card]')).toBeNull()
  })

  it('sauvegardée en externe (VM) : case enregistrée, mention neutre au lieu de l’alerte', async () => {
    setUser('admin')
    let external = false
    route('GET', '/api/backups', () => overview({ destinations: [], runs: [], settings: { external },
      health: { state: external ? 'external' : 'none', last_success_at: null, last_restore_test_at: null, failed: [] } }))
    route('PUT', '/api/backups/settings', (_e, body) => {
      external = (body as { external: boolean }).external
      return { settings: { external } }
    })
    await mountIn(BackupsPage)
    await settle()
    expect(document.body.querySelector('[data-backup-health="none"]')).not.toBeNull()
    await click(document.body.querySelector<HTMLElement>('[data-backup-external] button, button[data-backup-external]')!)
    await settle()
    expect(callsTo('PUT', '/api/backups/settings')[0]?.body).toEqual({ external: true })
    expect(document.body.querySelector('[data-backup-health="external"]')).not.toBeNull()
    expect(bodyText()).toContain('sauvegardée en externe')
    expect(bodyText()).not.toContain('n’est pas sauvegardée')
    expect(errors()).toHaveLength(0)
  })

  it('sauvegarde, essai et vérification déposés ; refus traduit en toast', async () => {
    setUser('admin')
    route('GET', '/api/backups', () => overview())
    route('POST', '/api/backups/runs', (_e, body) => ((body as { destination_id?: string }).destination_id ? { runs: [{ run_id: R1, request_id: 'q1' }] } : refused('untested')()))
    route('POST', `/api/backups/destinations/${D2}/test`, () => ({ destination: smb, request_id: 'q2' }))
    route('POST', `/api/backups/runs/${R1}/verify`, () => ({ run: ok, request_id: 'q3' }))
    await mountIn(BackupsPage)
    await settle()
    await click(document.body.querySelector('[data-backup-now]')!)
    expect(callsTo('POST', '/api/backups/runs')[0]?.body).toEqual({})
    expect(errors().at(-1)?.[0].title).toContain('testez-la d’abord')
    await click(document.body.querySelectorAll('[data-backup-run]')[0]!)
    expect(callsTo('POST', '/api/backups/runs')[1]?.body).toEqual({ destination_id: D1 })
    await click(document.body.querySelectorAll('[data-backup-test]')[1]!)
    expect(callsTo('POST', `/api/backups/destinations/${D2}/test`)).toHaveLength(1)
    await click(document.body.querySelector('[data-backup-verify]')!)
    expect(callsTo('POST', `/api/backups/runs/${R1}/verify`)).toHaveLength(1)
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'info' }))
  })

  it('opération en cours : indicateur d’attente, boutons désactivés, suivi périodique', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      setUser('admin')
      let n = 0
      route('GET', '/api/backups', () => {
        n++
        return overview({
          destinations: [{ ...smb, request: { id: 'q', status: 'running', code: null } }, local],
          runs: [{ ...ok, request: { id: 'q4', status: 'pending', code: null, mode: 'restore' } }, { ...failed, status: 'running', error: null }],
        })
      })
      await mountIn(BackupsPage)
      await settle()
      expect(bodyText()).toContain('Essai de la destination…')
      expect(bodyText()).toContain('Restauration en cours…')
      expect(document.body.querySelector<HTMLButtonElement>('[data-backup-restore]')!.disabled).toBe(true)
      expect(document.body.querySelectorAll<HTMLButtonElement>('[data-backup-remove]')[0]!.disabled).toBe(true)
      const before = n
      await vi.advanceTimersByTimeAsync(3100)
      await settle()
      expect(n).toBeGreaterThan(before)
    }
    finally {
      vi.useRealTimers()
    }
  })

  it('restauration seulement après la case cochée ; suppression confirmée', async () => {
    setUser('admin')
    route('GET', '/api/backups', () => overview())
    route('POST', `/api/backups/runs/${R1}/restore`, () => ({ run: ok, request_id: 'q5' }))
    route('DELETE', `/api/backups/destinations/${D2}`, () => ({ request_id: 'q6' }))
    await mountIn(BackupsPage)
    await settle()
    await click(document.body.querySelector('[data-backup-restore]')!)
    expect(document.body.querySelector('[data-backup-restore-modal]')).not.toBeNull()
    expect(bodyText()).toContain('sera perdu')
    expect(bodyText()).toContain('1.0.0')
    expect(buttons('Restaurer').at(-1)!.disabled).toBe(true)
    await click(document.body.querySelector('[role="dialog"] button[role="checkbox"], [role="dialog"] input[type="checkbox"]')!)
    await click(buttons('Restaurer').at(-1)!)
    expect(callsTo('POST', `/api/backups/runs/${R1}/restore`)[0]?.body).toEqual({ confirm: true })

    await click(document.body.querySelectorAll('[data-backup-remove]')[1]!)
    expect(bodyText()).toContain('restent sur la destination')
    await click(buttons('Supprimer').at(-1)!)
    expect(callsTo('DELETE', `/api/backups/destinations/${D2}`)).toHaveLength(1)
  })

  it('clé en attente : confirmation, nouvelle clé affichée une fois, reprise', async () => {
    setUser('admin')
    route('GET', '/api/backups', () => overview({ key: { state: 'pending', fingerprint: 'ab'.repeat(16), created_at: null },
      health: { state: 'key', last_success_at: null, last_restore_test_at: null, failed: [] } }))
    route('POST', '/api/backups/key', () => ({ key: { state: 'pending', fingerprint: 'cd'.repeat(16) }, value: KEY }))
    await mountIn(BackupsPage)
    await settle()
    expect(document.body.querySelector('[data-backup-now]')).toBeNull()
    expect(document.body.querySelector('[data-backup-run]')).toBeNull()
    await click(document.body.querySelector('[data-backup-key-confirm]')!)
    expect(document.body.querySelector('[data-backup-key-modal="confirm"]')).not.toBeNull()
    expect(document.body.querySelector('[data-backup-key-value]')).toBeNull()
    await click(button('Confirmer plus tard'))
    await settle()
    await click(document.body.querySelector('[data-backup-key-generate]')!)
    await settle()
    expect(document.body.querySelector('[data-backup-key-value]')?.textContent).toBe(KEY)
    expect(bodyText()).toContain('CD:CD:CD')
    await click(button('Confirmer plus tard'))
    await settle()
    expect(bodyText()).not.toContain(KEY)
    await click(document.body.querySelector('[data-backup-key-import-open]')!)
    expect(document.body.querySelector('[data-backup-key-modal="import"]')).not.toBeNull()
  })

  it('création d’une destination qui rend la clé : modale de la clé ouverte', async () => {
    setUser('admin')
    route('GET', '/api/backups', () => overview({ destinations: [], runs: [], key: { state: 'none', fingerprint: null, created_at: null } }))
    route('POST', '/api/backups/destinations', () => ({ destination: local, request_id: 'q7', key: { value: KEY, fingerprint: 'ef'.repeat(16) } }))
    await mountIn(BackupsPage)
    await settle()
    await click(document.body.querySelector('[data-backup-add]')!)
    await settle()
    input('data-backup-name', 'local')
    await click(document.body.querySelector('[data-backup-save]')!)
    await settle()
    expect(callsTo('POST', '/api/backups/destinations')[0]?.body).toEqual({ name: 'local', kind: 'local', config: {}, retention_count: 7, retention_days: 30, enabled: true })
    expect(document.body.querySelector('[data-backup-key-value]')?.textContent).toBe(KEY)
  })
})

describe('Modale de destination', () => {
  it('SMB : champs du type, compte et secret envoyés, refus affiché dans la modale', async () => {
    setUser('admin')
    let calls = 0
    route('POST', '/api/backups/destinations', () => {
      calls++
      if (calls === 1) throw createError({ statusCode: 400, statusMessage: 'E_VALIDATION', data: { code: 'E_VALIDATION', reason: 'config-share' } })
      return { destination: smb, request_id: 'q8' }
    })
    const w = await mountIn(DestinationModal, { props: { open: true, destination: null } })
    await settle()
    input('data-backup-name', 'nas')
    const kind = document.body.querySelector('[data-backup-kind]')
    expect(kind).not.toBeNull()
    // Le type se choisit dans la liste ; on le fixe ici par la valeur du composant.
    ;(w.vm as unknown as { $: { setupState: { kind: string } } }).$.setupState.kind = 'smb'
    await settle()
    expect(document.body.querySelector('[data-backup-field="share"]')).not.toBeNull()
    expect(document.body.querySelector('[data-backup-field="endpoint"]')).toBeNull()
    input('data-backup-field="host"', 'nas.exemple.test')
    input('data-backup-field="share"', 'a/b')
    input('data-backup-username', 'svc-backup')
    input('data-backup-secret', 'genere-a-lexecution')
    await click(document.body.querySelector('[data-backup-save]')!)
    await settle()
    expect(document.body.querySelector('[data-backup-form-error]')?.textContent).toContain('Nom de partage invalide')
    input('data-backup-field="share"', 'scanoria')
    await click(document.body.querySelector('[data-backup-save]')!)
    await settle()
    expect(callsTo('POST', '/api/backups/destinations')[1]?.body).toEqual({
      name: 'nas', kind: 'smb', config: { host: 'nas.exemple.test', share: 'scanoria', version: '3.1.1' },
      credential: { username: 'svc-backup', secret: 'genere-a-lexecution' }, retention_count: 7, retention_days: 30, enabled: true,
    })
    expect(w.emitted('saved')).toHaveLength(1)
  })

  it('modification S3 : type fixe, secret vide = inchangé, AC envoyée', async () => {
    setUser('admin')
    const s3: BackupDestination = { ...local, id: D2, name: 'objets', kind: 's3', config: { endpoint: 'https://s3.exemple.test', bucket: 'scanoria', ca_pem: '-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----' }, credential: { username: 'AKEXEMPLE', hint: '…1a2b' } }
    route('PUT', `/api/backups/destinations/${D2}`, () => ({ destination: s3, request_id: null }))
    await mountIn(DestinationModal, { props: { open: true, destination: s3 } })
    await settle()
    expect(document.body.querySelector('[data-backup-name]')).toBeNull()
    expect(bodyText()).toContain('…1a2b')
    expect(document.body.querySelector<HTMLInputElement>('[data-backup-secret] input, input[data-backup-secret]')!.value).toBe('')
    input('data-backup-field="prefix"', 'appliance/')
    await click(document.body.querySelector('[data-backup-save]')!)
    await settle()
    expect(callsTo('PUT', `/api/backups/destinations/${D2}`)[0]?.body).toEqual({
      config: { endpoint: 'https://s3.exemple.test', bucket: 'scanoria', prefix: 'appliance/', ca_pem: s3.config.ca_pem },
      retention_count: 7, retention_days: 30, enabled: true,
    })
  })
})

describe('Modale de la clé', () => {
  it('affichée : copie, confirmation par la clé entière, erreur traduite', async () => {
    setUser('admin')
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    let n = 0
    route('POST', '/api/backups/key/confirm', () => {
      n++
      if (n === 1) throw createError({ statusCode: 400, statusMessage: 'E_VALIDATION', data: { code: 'E_VALIDATION', reason: 'key-mismatch' } })
      return { key: { state: 'confirmed' } }
    })
    const w = await mountIn(KeyModal, { props: { open: true, mode: 'shown', value: KEY, fingerprint: 'ab'.repeat(16) } })
    await settle()
    await click(button('Copier'))
    expect(writeText).toHaveBeenCalledWith(KEY)
    const submit = () => document.body.querySelector<HTMLButtonElement>('[data-backup-key-submit]')!
    expect(submit().disabled).toBe(true)
    input('data-backup-key-retype', 'z'.repeat(43))
    await settle()
    await click(submit())
    await settle()
    expect(document.body.querySelector('[data-backup-key-error]')?.textContent).toContain('n’est pas la clé')
    input('data-backup-key-retype', KEY)
    await settle()
    await click(submit())
    await settle()
    expect(callsTo('POST', '/api/backups/key/confirm')[1]?.body).toEqual({ value: KEY })
    expect(w.emitted('done')).toHaveLength(1)
    expect(w.emitted('cleared')).toHaveLength(1)
  })

  it('reprise : clé de 43 caractères exigée, envoyée telle quelle', async () => {
    setUser('admin')
    route('POST', '/api/backups/key', () => ({ key: { state: 'confirmed' } }))
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: vi.fn().mockRejectedValue(new Error('x')) }, configurable: true })
    const w = await mountIn(KeyModal, { props: { open: true, mode: 'import' } })
    await settle()
    const submit = () => document.body.querySelector<HTMLButtonElement>('[data-backup-key-submit]')!
    input('data-backup-key-import', 'court')
    await settle()
    expect(submit().disabled).toBe(true)
    input('data-backup-key-import', ` ${KEY} `)
    await settle()
    await click(submit())
    await settle()
    expect(callsTo('POST', '/api/backups/key')[0]?.body).toEqual({ mode: 'import', value: KEY })
    expect(w.emitted('done')).toHaveLength(1)
  })
})

describe('Bandeau du tableau de bord', () => {
  it('signale un problème aux administrateurs, rien quand tout va bien ou pour un lecteur', async () => {
    setUser('admin')
    route('GET', '/api/backups', () => overview({ health: { state: 'untested', last_success_at: '2026-11-30T01:20:00Z', last_restore_test_at: null, failed: [] } }))
    await mountIn(BackupBanner)
    await settle()
    expect(document.body.querySelector('[data-backup-banner="untested"]')).not.toBeNull()
    expect(bodyText()).toContain('30 jours')
    resetApi()
    clearBody()
    route('GET', '/api/backups', () => overview())
    await mountIn(BackupBanner)
    await settle()
    expect(bodyText()).toContain('nas')
    resetApi()
    clearBody()
    route('GET', '/api/backups', () => overview({ health: { state: 'ok', last_success_at: null, last_restore_test_at: null, failed: [] } }))
    await mountIn(BackupBanner)
    await settle()
    expect(document.body.querySelector('[data-backup-banner]')).toBeNull()
    resetApi()
    clearBody()
    route('GET', '/api/backups', () => overview({ health: { state: 'external', last_success_at: null, last_restore_test_at: null, failed: [] } }))
    await mountIn(BackupBanner)
    await settle()
    expect(document.body.querySelector('[data-backup-banner]')).toBeNull()
    resetApi()
    clearBody()
    route('GET', '/api/backups', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(BackupBanner)
    await settle()
    expect(document.body.querySelector('[data-backup-banner]')).toBeNull()
    const before = callsTo('GET', '/api/backups').length
    setUser('viewer')
    await mountIn(BackupBanner)
    await settle()
    expect(callsTo('GET', '/api/backups')).toHaveLength(before)
  })
})
