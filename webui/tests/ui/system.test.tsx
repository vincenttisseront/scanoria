// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Pages migrées vers React en 1.2.9 : Système (nom, réseaux d'administration)
// et TLS. Actions réservées aux administrateurs, modales de confirmation de la
// console, indicateurs d'attente pendant les demandes au service root.

import { fireEvent, render, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { pause } from '#ui/lib/helper-request'
import { importParams } from '#ui/pages/Tls'
import { networksValid, parseNetworks } from '#ui/pages/System'
import { ErrorAlert } from '#ui/components/ErrorAlert'
import { ApiError } from '#ui/lib/api'
import { callsTo, Providers, renderApp, route, screen, session, settle, user } from './helpers'

function state(tls: Record<string, unknown> = {}, over: Record<string, unknown> = {}) {
  return {
    available: true,
    console_version: '0.1.0',
    state: {
      generated_at: '2026-11-23T08:00:00Z',
      appliance: { fqdn: 'analyse.exemple.test', version: '0.1.0' },
      tls: {
        mode: 'internal',
        subject_alt_names: ['analyse.exemple.test', '*.analyse.exemple.test'],
        not_before: '2026-11-01T00:00:00Z',
        not_after: '2099-01-01T00:00:00Z',
        fingerprint_sha256: 'aabbccdd',
        ca_fingerprint_sha256: '0011',
        ...tls,
      },
      firewall: { loaded: true, admin_networks: ['192.0.2.0/24'] },
      ...over,
    },
  }
}

/** Demande au service root : dépôt puis résultat final au premier suivi. */
function helperRoute(path: string, id: string, final: Record<string, unknown> = { status: 'ok', code: 'OK' }) {
  route('POST', path, () => ({ request_id: id }))
  route('GET', `/api/requests/${id}`, () => ({ id, type: 'x', step: null, message: null, output: null, ...final }))
}

/** Modale de confirmation ouverte (les autres restent montées, fermées). */
function dialog(): HTMLElement {
  const open = screen.getAllByTestId('confirm-dialog').filter(d => d.closest('dialog')?.open)
  expect(open).toHaveLength(1)
  return open[0]!
}
const btn = (name: string, root: HTMLElement = document.body) => within(root).getByRole('button', { name }) as HTMLButtonElement
const disabled = (b: HTMLElement) => b.hasAttribute('disabled') || b.getAttribute('aria-disabled') === 'true'
const readOnly = (e: HTMLElement) => e.hasAttribute('disabled') || e.getAttribute('aria-disabled') === 'true'

beforeEach(() => {
  vi.spyOn(pause, 'wait').mockResolvedValue()
})
afterEach(() => {
  vi.restoreAllMocks()
})

describe('système', () => {
  it('lecteur : champs désactivés, actions masquées, mention « réservé aux administrateurs »', async () => {
    route('GET', '/api/state', () => state())
    const { container } = await renderApp('/system')
    expect(container.textContent).toContain('Nom actuel : analyse.exemple.test')
    expect(container.textContent).toContain('Réservé aux administrateurs.')
    expect(screen.queryByRole('button', { name: 'Changer le nom' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Appliquer' })).toBeNull()
    const input = screen.getByLabelText('Nom complet') as HTMLInputElement
    expect(input.value).toBe('analyse.exemple.test')
    expect(readOnly(input)).toBe(true)
  })

  it('changement de nom : validation, conseil DNS, modale avec case à cocher, demande', async () => {
    route('GET', '/api/state', () => state())
    helperRoute('/api/system/hostname', 'h1')
    const { container } = await renderApp('/system', { user: user('admin') })
    expect(disabled(btn('Changer le nom'))).toBe(true)
    const input = screen.getByLabelText('Nom complet')
    fireEvent.change(input, { target: { value: 'pas un nom' } })
    expect(container.textContent).toContain('Certaines valeurs sont invalides.')
    fireEvent.change(input, { target: { value: 'Console.Exemple.Test' } })
    expect(container.textContent).toContain('console.exemple.test et *.console.exemple.test')
    fireEvent.click(btn('Changer le nom'))
    await settle()
    expect(dialog().textContent).toContain('Changer le nom de l’appliance ?')
    expect(disabled(btn('Confirmer', dialog()))).toBe(true)
    fireEvent.click(within(dialog()).getByRole('checkbox'))
    expect(disabled(btn('Confirmer', dialog()))).toBe(false)
    fireEvent.click(btn('Confirmer', dialog()))
    await settle()
    expect(callsTo('POST', '/api/system/hostname')[0]!.body).toEqual({ fqdn: 'console.exemple.test' })
    expect(callsTo('GET', '/api/state').length).toBeGreaterThanOrEqual(2)
    expect(document.body.textContent).toContain('Terminé avec succès.')
  })

  it('réseaux : réseau invalide signalé, liste confirmée, perte d’accès autorisée explicitement', async () => {
    route('GET', '/api/state', () => state())
    helperRoute('/api/system/admin-networks', 'n1', { status: 'error', code: 'E_LOCKOUT' })
    const { container } = await renderApp('/system', { user: user('admin'), address: '192.0.2.10' })
    expect(container.textContent).toContain('Votre adresse vue par la console : 192.0.2.10')
    const area = screen.getByLabelText('Réseaux (CIDR)') as HTMLTextAreaElement
    expect(area.value).toBe('192.0.2.0/24')
    fireEvent.change(area, { target: { value: '192.0.2.0/24\n300.1.1.1/8' } })
    expect(container.textContent).toContain('Réseau invalide : 300.1.1.1/8')
    expect(disabled(btn('Appliquer'))).toBe(true)
    fireEvent.change(area, { target: { value: '192.0.2.0/24, 198.51.100.0/24' } })
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(btn('Appliquer'))
    await settle()
    expect(screen.getByTestId('networks-list').textContent).toContain('198.51.100.0/24')
    expect(dialog().textContent).toContain('vous avez autorisé la perte de votre propre accès')
    fireEvent.click(btn('Confirmer', dialog()))
    await settle()
    expect(callsTo('POST', '/api/system/admin-networks')[0]!.body).toEqual({
      networks: ['192.0.2.0/24', '198.51.100.0/24'], allow_self_lockout: true,
    })
    expect(document.body.textContent).toContain('Refusé : votre propre adresse ne serait plus autorisée (risque de perte d’accès).')
  })

  it('état indisponible et échec de chargement : alertes avec aide', async () => {
    route('GET', '/api/state', () => ({ available: false, reason: 'stale', age_seconds: 900, state: null, console_version: '0.1.0' }))
    const { container } = await renderApp('/system')
    expect(container.textContent).toContain('900')
    expect(screen.getByTestId('error-command').textContent).toContain('systemctl status scanoria-helper')
  })

  it('page quittée pendant une demande : le suivi continue jusqu’au résultat', async () => {
    route('GET', '/api/state', () => state())
    let polls = 0
    route('POST', '/api/system/hostname', () => ({ request_id: 'h2' }))
    route('GET', '/api/requests/h2', () => {
      polls += 1
      return { id: 'h2', type: 'x', step: null, message: null, output: null, status: polls < 3 ? 'running' : 'ok', code: 'OK' }
    })
    const { unmount } = await renderApp('/system', { user: user('admin') })
    fireEvent.change(screen.getByLabelText('Nom complet'), { target: { value: 'console.exemple.test' } })
    fireEvent.click(btn('Changer le nom'))
    await settle()
    fireEvent.click(within(dialog()).getByRole('checkbox'))
    let release!: () => void
    vi.mocked(pause.wait).mockImplementationOnce(() => new Promise<void>((r) => {
      release = r
    }))
    fireEvent.click(btn('Confirmer', dialog()))
    await settle()
    unmount()
    release()
    await settle()
    expect(polls).toBe(3)
  })

  it('analyse des réseaux saisis', () => {
    expect(parseNetworks(' 192.0.2.0/24,\n2001:DB8::/32 ')).toEqual(['192.0.2.0/24', '2001:db8::/32'])
    expect(networksValid(['192.0.2.0/24'])).toBe(true)
    expect(networksValid([])).toBe(false)
    expect(networksValid(['192.0.2.0/24', '192.0.2.0/24'])).toBe(false)
    expect(networksValid(['192.0.2.1'])).toBe(false)
  })
})

describe('TLS', () => {
  const CERT = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
  const KEY = '-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----'

  it('lecteur : certificat affiché, téléchargement de l’AC, ni renouvellement ni import', async () => {
    route('GET', '/api/state', () => state())
    const { container } = await renderApp('/system/tls')
    expect(container.textContent).toContain('AC interne')
    expect(container.textContent).toContain('analyse.exemple.test, *.analyse.exemple.test')
    expect(screen.getByTestId('tls-fingerprint').textContent).toBe('AA:BB:CC:DD')
    expect(container.textContent).toContain('00:11')
    expect(container.querySelector('a[href="/api/system/tls/ca"]')).not.toBeNull()
    expect(screen.queryByRole('button', { name: 'Renouveler le certificat interne' })).toBeNull()
    expect(container.textContent).not.toContain('Importer un certificat')
  })

  it('renouvellement confirmé par une modale', async () => {
    route('GET', '/api/state', () => state())
    helperRoute('/api/system/tls/issue', 't1')
    await renderApp('/system/tls', { user: user('admin') })
    fireEvent.click(btn('Renouveler le certificat interne'))
    await settle()
    expect(dialog().textContent).toContain('Émettre un nouveau certificat interne ?')
    fireEvent.click(btn('Confirmer', dialog()))
    await settle()
    expect(callsTo('POST', '/api/system/tls/issue')[0]!.body).toEqual({ force: true })
  })

  it('import : PEM validés, chargement d’un fichier, clé effacée après la demande', async () => {
    route('GET', '/api/state', () => state({ mode: 'imported' }))
    helperRoute('/api/system/tls/import', 't2')
    const { container } = await renderApp('/system/tls', { user: user('admin') })
    expect(container.textContent).toContain('Certificat importé')
    const areas = Array.from(container.querySelectorAll('textarea'))
    expect(disabled(btn('Importer'))).toBe(true)
    fireEvent.change(areas[0]!, { target: { value: CERT } })
    const input = container.querySelectorAll('input[type="file"]')[1]!
    fireEvent.change(input, { target: { files: [new File([KEY], 'cle.key', { type: 'text/plain' })] } })
    await settle()
    expect(areas[1]!.value).toBe(KEY)
    fireEvent.change(areas[2]!, { target: { value: CERT } })
    expect(disabled(btn('Importer'))).toBe(false)
    fireEvent.click(btn('Importer'))
    await settle()
    fireEvent.click(btn('Confirmer', dialog()))
    await settle()
    expect(callsTo('POST', '/api/system/tls/import')[0]!.body).toEqual({ cert_pem: `${CERT}\n`, key_pem: `${KEY}\n`, chain_pem: `${CERT}\n` })
    for (const a of areas) expect(a.value).toBe('')
  })

  it('import refusé : la clé est effacée, le certificat conservé', async () => {
    route('GET', '/api/state', () => state())
    helperRoute('/api/system/tls/import', 't3', { status: 'error', code: 'E_CERT_NAMES' })
    const { container } = await renderApp('/system/tls', { user: user('admin') })
    const areas = Array.from(container.querySelectorAll('textarea'))
    fireEvent.change(areas[0]!, { target: { value: CERT } })
    fireEvent.change(areas[1]!, { target: { value: KEY } })
    fireEvent.click(btn('Importer'))
    await settle()
    fireEvent.click(btn('Confirmer', dialog()))
    await settle()
    expect(callsTo('POST', '/api/system/tls/import')[0]!.body).toEqual({ cert_pem: `${CERT}\n`, key_pem: `${KEY}\n` })
    expect(areas[0]!.value).toBe(CERT)
    expect(areas[1]!.value).toBe('')
    expect(document.body.textContent).toContain('Le certificat doit couvrir le nom de l’appliance et *.nom.')
  })

  it('paramètres d’import : chaîne facultative, fin de ligne ajoutée', () => {
    expect(importParams({ cert: ' a ', key: 'b', chain: '' })).toEqual({ cert_pem: 'a\n', key_pem: 'b\n' })
    expect(importParams({ cert: '', key: '', chain: 'c' })).toEqual({ cert_pem: '', key_pem: '', chain_pem: 'c\n' })
  })
})

describe('message d’erreur actionnable', () => {
  it('cause, action, commande copiée, liens vers l’aide et la page qui corrige', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } })
    render(<Providers initial={session(user('admin'))}><ErrorAlert code="E_CATALOG_UNAVAILABLE" title="Catalogue indisponible" /></Providers>)
    const alert = screen.getByTestId('error-alert')
    expect(alert.textContent).toContain('Catalogue indisponible')
    expect(screen.getByTestId('error-command').textContent).toContain('journalctl -u scanoria-helper')
    fireEvent.click(within(alert).getByRole('button', { name: 'Copier la commande' }))
    await settle()
    expect(writeText).toHaveBeenCalledWith('sudo journalctl -u scanoria-helper -n 50')
    expect(alert.querySelector('a[href^="/docs/GUIDE-ADMINISTRATION.md#"]')).not.toBeNull()
    expect(alert.querySelector('a[href="/system/offline"]')).not.toBeNull()
    vi.unstubAllGlobals()
  })

  it('erreur de l’API sans aide connue : message générique, sans commande', () => {
    render(<Providers initial={session(user('admin'))}><ErrorAlert error={new ApiError(418, 'E_INCONNU', 'x')} /></Providers>)
    expect(screen.getByTestId('error-alert').textContent).toContain('Une erreur est survenue')
    expect(screen.queryByTestId('error-command')).toBeNull()
  })
})
