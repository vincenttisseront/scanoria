// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Tickets (0.9, chantier B : H9, I26) : page Système > Tickets (gestionnaire
// de forge d'office, déclaration Jira, vérification, désactivation et
// suppression confirmées dans une modale), réglage par projet, et ticket du
// résultat (état, synchronisation, « proposé par IA », création à la main).

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { createError } from 'h3'
import { apiFail, bodyText, button, buttons, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import TicketsPage from '~/pages/system/tickets.vue'
import FindingTicket from '~/components/tickets/FindingTicket.vue'
import ProjectTickets from '~/components/tickets/ProjectTickets.vue'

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

function input(el: HTMLInputElement, value: string) {
  el.value = value
  el.dispatchEvent(new Event('input'))
}
const errors = () => toastAdd.mock.calls.filter(([a]) => a.color === 'error')

const forgeTracker = { id: 't1', kind: 'forgejo', name: 'Forge', base_url: null, forge_name: 'Forge', enabled: true, config: { auto: true }, last_error: null, token: null, projects: 3, open_tickets: 2 }
const jiraTracker = { id: 't2', kind: 'jira', name: 'Jira', base_url: 'https://jira.exemple.test', forge_name: null, enabled: true, config: { issue_type: 'Bug' }, last_error: 'missing-permission', token: { hint: '…ab12', rotated_at: null }, projects: 0, open_tickets: 0 }

describe('Système > Tickets', () => {
  it('lecteur : réservé aux administrateurs, aucun appel', async () => {
    setUser('operator')
    await mountIn(TicketsPage)
    await settle()
    expect(callsTo('GET', '/api/tickets/trackers')).toHaveLength(0)
    expect(bodyText()).toContain('administrateur')
  })

  it('administrateur : liste, droit manquant signalé, déclaration Jira, vérification', async () => {
    setUser('admin')
    route('GET', '/api/tickets/trackers', () => ({ items: [forgeTracker, jiraTracker] }))
    route('POST', '/api/tickets/trackers', () => ({ id: 't3' }))
    route('POST', '/api/tickets/trackers/t2/check', () => ({ ok: false, code: 'E_FORGE_AUTH' }))
    route('POST', '/api/tickets/trackers/t1/check', () => ({ ok: true, code: null }))
    await mountIn(TicketsPage)
    await settle()
    const text = bodyText()
    expect(text).toContain('Forge Forge, choisie d\'office pour ses projets')
    expect(text).toContain('3 projet(s), 2 ticket(s) ouvert(s)')
    expect(text).toContain('jeton …ab12')
    expect(text).toContain('Droit d\'écriture des tickets manquant')
    // Supprimer : Jira seulement.
    expect(buttons('Supprimer')).toHaveLength(1)

    await click(document.body.querySelector('[data-testid="tracker-add"]')!)
    expect(button('Enregistrer').disabled).toBe(true)
    input(document.body.querySelector<HTMLInputElement>('[data-testid="tracker-name"] input, input[data-testid="tracker-name"]')!, 'Jira 2')
    input(document.body.querySelector<HTMLInputElement>('[data-testid="tracker-url"] input, input[data-testid="tracker-url"]')!, ' https://jira2.exemple.test ')
    input(document.body.querySelector<HTMLInputElement>('[data-testid="tracker-token"] input, input[data-testid="tracker-token"]')!, 'x'.repeat(24))
    await settle()
    await click(button('Enregistrer'))
    expect(callsTo('POST', '/api/tickets/trackers')[0]?.body).toEqual({ kind: 'jira', name: 'Jira 2', base_url: 'https://jira2.exemple.test', token: 'x'.repeat(24) })

    const checks = document.body.querySelectorAll('[data-testid="tracker-check"]')
    await click(checks[1]!)
    expect(errors()).toHaveLength(1)
    expect(errors()[0]![0].title).toContain('accès refusé')
    await click(checks[0]!)
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'success' }))
  })

  it('modification sans ressaisir le jeton, désactivation et suppression confirmées', async () => {
    setUser('admin')
    route('GET', '/api/tickets/trackers', () => ({ items: [forgeTracker, { ...jiraTracker, last_error: null }] }))
    route('PATCH', '/api/tickets/trackers/t2', () => ({ id: 't2' }))
    route('PATCH', '/api/tickets/trackers/t1', () => ({ id: 't1' }))
    route('DELETE', '/api/tickets/trackers/t2', () => null)
    await mountIn(TicketsPage)
    await settle()
    await click(button('Modifier'))
    await click(button('Enregistrer'))
    expect(callsTo('PATCH', '/api/tickets/trackers/t2')[0]?.body).toEqual({ name: 'Jira', issue_type: 'Bug', locale: null })

    await click(buttons('Désactiver')[0]!)
    expect(bodyText()).toContain('Plus aucun ticket ne sera créé')
    await click(buttons('Désactiver').at(-1)!)
    expect(callsTo('PATCH', '/api/tickets/trackers/t1')[0]?.body).toEqual({ enabled: false })

    await click(button('Supprimer'))
    expect(bodyText()).toContain('irréversible')
    await click(buttons('Supprimer').at(-1)!)
    expect(callsTo('DELETE', '/api/tickets/trackers/t2')).toHaveLength(1)
  })

  it('erreurs en toast, liste vide', async () => {
    setUser('admin')
    route('GET', '/api/tickets/trackers', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(TicketsPage)
    await settle()
    expect(bodyText()).toContain('Aucun gestionnaire')
    expect(errors()).toHaveLength(1)
  })
})

const P = 'p1'
const projectView = (patch: Record<string, unknown> = {}) => ({ tracker: { id: 't1', kind: 'forgejo', name: 'Forge' }, automatic: true, target: 'equipe/app', status: 'ok', min_severity: 'high', ai_opt_out: false, ...patch })

describe('tickets du projet', () => {
  it('lecteur : gestionnaire d\'office, cible et seuil, sans réglage', async () => {
    setUser('viewer')
    route('GET', `/api/tickets/projects/${P}`, () => projectView({ status: 'missing-permission', ai_opt_out: true }))
    await mountIn(ProjectTickets, { props: { projectId: P } })
    await settle()
    const text = bodyText()
    expect(text).toContain('equipe/app')
    expect(text).toContain('élevée et plus')
    expect(text).toContain('aucun envoi à l\'IA')
    expect(text).toContain('Droit d\'écriture des tickets manquant')
    expect(document.body.querySelector('[data-testid="project-tickets-edit"]')).toBeNull()
  })

  it('administrateur : choix de Jira, clé validée avant enregistrement', async () => {
    setUser('admin')
    route('GET', `/api/tickets/projects/${P}`, () => projectView())
    route('GET', '/api/tickets/trackers', () => ({ items: [forgeTracker, jiraTracker] }))
    route('PUT', `/api/tickets/projects/${P}`, () => projectView({ min_severity: 'off' }))
    await mountIn(ProjectTickets, { props: { projectId: P } })
    await settle()
    await click(document.body.querySelector('[data-testid="project-tickets-edit"]')!)
    await settle()
    await click(button('Enregistrer'))
    expect(callsTo('PUT', `/api/tickets/projects/${P}`)[0]?.body).toEqual({ tracker_id: null, project_key: null, min_severity: 'high' })
  })

  it('erreur de chargement en toast', async () => {
    setUser('viewer')
    route('GET', `/api/tickets/projects/${P}`, () => apiFail(404, 'E_NOT_FOUND'))
    await mountIn(ProjectTickets, { props: { projectId: P } })
    await settle()
    expect(errors()).toHaveLength(1)
  })
})

const F = 'f1'
const ticket = { id: 'k1', external_id: '12', external_url: 'https://forge.exemple.test/equipe/app/issues/12', state: 'closed', title: 'Requête SQL', ai_drafted: true, linked_by: 'similar', last_synced_at: '2026-11-28T08:00:00Z', closed_at: '2026-11-28T09:00:00Z', verify_scan: { id: 's9', number: 9, status: 'done' }, tracker: { id: 't1', kind: 'forgejo', name: 'Forge' } }

describe('ticket du résultat', () => {
  it('ticket fermé : lien, état, IA, analyse de vérification', async () => {
    setUser('viewer')
    route('GET', `/api/tickets/findings/${F}`, () => ({ ticket, can_create: false, reason: null, automatic: false, project: projectView() }))
    await mountIn(FindingTicket, { props: { findingId: F, status: 'confirmed' } })
    await settle()
    const text = bodyText()
    expect(text).toContain('Forge 12')
    expect(text).toContain('Fermé')
    expect(text).toContain('Proposé par IA')
    expect(text).toContain('Rattaché (semblable)')
    expect(text).toContain('Analyse de vérification n° 9')
    const link = document.body.querySelector<HTMLAnchorElement>('[data-testid="finding-ticket-link"]')!
    expect(link.getAttribute('href')).toBe(ticket.external_url)
    expect(link.getAttribute('rel')).toContain('noopener')
  })

  it('confirmé sous le seuil : création par un opérateur', async () => {
    setUser('operator')
    let created = false
    route('GET', `/api/tickets/findings/${F}`, () => ({ ticket: null, can_create: true, reason: 'below-threshold', automatic: false, project: projectView() }))
    route('POST', `/api/tickets/findings/${F}`, () => {
      created = true
      return { outcome: 'created', ticket: { ...ticket, state: 'open', ai_drafted: false, linked_by: 'created' }, can_create: false, reason: null, automatic: false, project: projectView() }
    })
    await mountIn(FindingTicket, { props: { findingId: F, status: 'confirmed' } })
    await settle()
    expect(bodyText()).toContain('Gravité sous le seuil du projet')
    await click(document.body.querySelector('[data-testid="finding-ticket-create"]')!)
    expect(created).toBe(true)
    expect(bodyText()).toContain('Ouvert')
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ title: 'Ticket créé.' }))
  })

  it('création refusée : raison en toast ; lecteur sans bouton ; création automatique annoncée', async () => {
    setUser('operator')
    route('GET', `/api/tickets/findings/${F}`, () => ({ ticket: null, can_create: true, reason: null, automatic: true, project: projectView() }))
    route('POST', `/api/tickets/findings/${F}`, () => {
      throw createError({ statusCode: 409, statusMessage: 'E_PRECONDITION', data: { code: 'E_PRECONDITION', reason: 'busy' } })
    })
    await mountIn(FindingTicket, { props: { findingId: F, status: 'confirmed' } })
    await settle()
    expect(bodyText()).toContain('sera créé automatiquement dans Forge')
    await click(document.body.querySelector('[data-testid="finding-ticket-create"]')!)
    expect(errors()[0]?.[0].title).toBe('Création déjà en cours, réessayez dans un instant.')
  })

  it('lecteur : aucun bouton', async () => {
    setUser('viewer')
    route('GET', `/api/tickets/findings/${F}`, () => ({ ticket: null, can_create: true, reason: 'not-confirmed', automatic: false, project: projectView() }))
    await mountIn(FindingTicket, { props: { findingId: F, status: 'new' } })
    await settle()
    expect(bodyText()).toContain('quand une personne confirme')
    expect(document.body.querySelector('[data-testid="finding-ticket-create"]')).toBeNull()
  })
})
