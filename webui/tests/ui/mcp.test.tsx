// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page « Accès MCP » (1.4.0, M2 et M8) : jetons personnels, modale
// d'information au premier jeton, valeur affichée une fois, révocation,
// interrupteur et journal pour l'administrateur.

import { fireEvent, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { claudeCommand, tokenBody, type McpToken } from '#ui/pages/Mcp'
import { callsTo, renderApp, route, screen, settle, user } from './helpers'

const btn = (name: string | RegExp, root: HTMLElement = document.body) => within(root).getByRole('button', { name }) as HTMLButtonElement
const disabled = (b: HTMLElement) => b.hasAttribute('disabled') || b.getAttribute('aria-disabled') === 'true'
function openDialog(testId: string): HTMLElement {
  const open = screen.getAllByTestId(testId).filter(d => d.closest('dialog')?.open)
  expect(open).toHaveLength(1)
  return open[0]!
}

const ENDPOINT = 'https://analyse.exemple.test/mcp'
const TOKEN: McpToken = {
  id: '6f1c2f0e-1111-4222-8333-944455556666', user_id: '1', username: 'alice', name: 'portable', prefix: 'scp_Ab12',
  scopes: ['read'], project_ids: null, created_at: '2026-12-19T08:00:00Z', expires_at: '2027-01-18T08:00:00Z',
  last_used_at: null, revoked_at: null, state: 'active',
}
function mine(items: McpToken[], over: Record<string, unknown> = {}) {
  return {
    items, calls: [], enabled: true, endpoint: ENDPOINT, scopes: ['read'], default_days: 30, max_days: 90,
    effective_role: 'viewer', ...over,
  }
}

describe('aides', () => {
  it('commande Claude Code et corps de création', () => {
    expect(claudeCommand(ENDPOINT, 'scp_x')).toBe(`claude mcp add --transport http scanoria ${ENDPOINT} --header "Authorization: Bearer scp_x"`)
    expect(tokenBody({ name: ' poste ', days: 400, projects: [] }, 90)).toEqual({ name: 'poste', expires_in_days: 90, scopes: ['read'], project_ids: null })
    expect(tokenBody({ name: 'a', days: 0, projects: ['p'] }, 90)).toMatchObject({ expires_in_days: 1, project_ids: ['p'] })
  })
})

describe('accès MCP', () => {
  it('premier jeton : modale d’information, formulaire, jeton affiché une fois avec la commande', async () => {
    let items: McpToken[] = []
    route('GET', '/api/account/mcp-tokens', () => mine(items))
    route('GET', '/api/projects', () => ({ items: [
      { id: 'a', name: 'Alpha', slug: 'alpha', ai_opt_out: false },
      { id: 'b', name: 'Bêta', slug: 'beta', ai_opt_out: true },
    ] }))
    route('POST', '/api/account/mcp-tokens', () => {
      items = [TOKEN]
      return { token: 'scp_valeur-de-test', item: TOKEN, endpoint: ENDPOINT }
    })
    const { container } = await renderApp('/system/mcp', { user: user('viewer') })
    expect(screen.getByTestId('mcp-endpoint').textContent).toBe(ENDPOINT)
    expect(container.textContent).toContain('Aucun jeton MCP.')
    expect(screen.queryByTestId('mcp-admin')).toBeNull()

    fireEvent.click(btn('Nouveau jeton MCP'))
    await settle()
    const info = openDialog('confirm-dialog')
    expect(info.textContent).toContain('hors du réseau de l’entreprise')
    expect(disabled(btn('Continuer', info))).toBe(true)
    fireEvent.click(within(info).getByLabelText(/compris/))
    fireEvent.click(btn('Continuer', info))
    await settle()

    const dlg = openDialog('mcp-create')
    expect(disabled(btn('Créer', dlg))).toBe(true)
    fireEvent.change(within(dlg).getByLabelText(/Nom du jeton/), { target: { value: ' portable ' } })
    expect(disabled(btn('Créer', dlg))).toBe(false)
    fireEvent.click(btn('Créer', dlg))
    await settle()
    expect(callsTo('POST', '/api/account/mcp-tokens')[0]!.body).toEqual({ name: 'portable', expires_in_days: 30, scopes: ['read'], project_ids: null })

    const shown = openDialog('mcp-created')
    expect(shown.textContent).toContain('scp_valeur-de-test')
    expect(shown.textContent).toContain(`claude mcp add --transport http scanoria ${ENDPOINT}`)
    expect(shown.textContent).toContain('il ne sera plus jamais affiché')
    fireEvent.click(btn('J’ai copié le jeton', shown))
    await settle()
    expect(container.textContent).not.toContain('scp_valeur-de-test')
    expect(screen.getByTestId('mcp-mine').textContent).toContain('scp_Ab12…')
  })

  it('jetons existants : pas de modale d’information ; révocation confirmée', async () => {
    let items = [TOKEN]
    route('GET', '/api/account/mcp-tokens', () => mine(items))
    route('GET', '/api/projects', () => ({ items: [] }))
    route('DELETE', `/api/account/mcp-tokens/${TOKEN.id}`, () => {
      items = [{ ...TOKEN, state: 'revoked', revoked_at: '2026-12-19T09:00:00Z' }]
      return { ok: true }
    })
    const { container } = await renderApp('/system/mcp', { user: user('operator') })
    fireEvent.click(btn('Nouveau jeton MCP'))
    await settle()
    openDialog('mcp-create')
    fireEvent.click(btn('Annuler', openDialog('mcp-create')))
    await settle()

    fireEvent.click(btn('Révoquer', screen.getByTestId('mcp-mine')))
    await settle()
    const confirm = openDialog('confirm-dialog')
    expect(confirm.textContent).toContain('Révoquer le jeton « portable » ?')
    fireEvent.click(btn('Révoquer', confirm))
    await settle()
    expect(callsTo('DELETE', `/api/account/mcp-tokens/${TOKEN.id}`)).toHaveLength(1)
    expect(container.textContent).toContain('Jeton révoqué.')
    expect(screen.getByTestId('mcp-mine').textContent).toContain('révoqué')
  })

  it('opérateur : droits d’action cochés envoyés dans les portées', async () => {
    route('GET', '/api/account/mcp-tokens', () => mine([TOKEN], { effective_role: 'operator', scopes: ['read', 'scan', 'exception:request'] }))
    route('GET', '/api/projects', () => ({ items: [] }))
    route('POST', '/api/account/mcp-tokens', () => ({ token: 'scp_valeur-de-test', item: { ...TOKEN, scopes: ['read', 'scan'] }, endpoint: ENDPOINT }))
    await renderApp('/system/mcp', { user: user('operator') })
    expect(screen.getByTestId('mcp-mine').textContent).toContain('lecture')
    fireEvent.click(btn('Nouveau jeton MCP'))
    await settle()
    const dlg = openDialog('mcp-create')
    expect(dlg.textContent).not.toContain('demandent le rôle opérateur')
    fireEvent.change(within(dlg).getByLabelText(/Nom du jeton/), { target: { value: 'ci' } })
    fireEvent.click(within(dlg).getByLabelText(/Lancer une analyse/))
    fireEvent.click(within(dlg).getByLabelText(/Demander une exception/))
    fireEvent.click(within(dlg).getByLabelText(/Demander une exception/))
    fireEvent.click(btn('Créer', dlg))
    await settle()
    expect(callsTo('POST', '/api/account/mcp-tokens')[0]!.body).toEqual({ name: 'ci', expires_in_days: 30, scopes: ['read', 'scan'], project_ids: null })
    expect(tokenBody({ name: 'a', days: 30, projects: [], scan: true, exception: true }, 90).scopes).toEqual(['read', 'scan', 'exception:request'])
  })

  it('lecteur : les droits d’action sont expliqués, pas proposés', async () => {
    route('GET', '/api/account/mcp-tokens', () => mine([TOKEN]))
    route('GET', '/api/projects', () => ({ items: [] }))
    await renderApp('/system/mcp', { user: user('viewer') })
    fireEvent.click(btn('Nouveau jeton MCP'))
    await settle()
    const dlg = openDialog('mcp-create')
    expect(dlg.textContent).toContain('demandent le rôle opérateur')
    expect(within(dlg).queryByLabelText(/Lancer une analyse/)).toBeNull()
  })

  it('serveur désactivé : bandeau, création impossible', async () => {
    route('GET', '/api/account/mcp-tokens', () => mine([], { enabled: false }))
    const { container } = await renderApp('/system/mcp', { user: user('viewer') })
    expect(container.textContent).toContain('désactivé par un administrateur')
    expect(disabled(btn('Nouveau jeton MCP'))).toBe(true)
  })

  it('administrateur : interrupteur, jetons de tous, journal, révocation par la route système', async () => {
    route('GET', '/api/account/mcp-tokens', () => mine([], { effective_role: 'operator' }))
    const other = { ...TOKEN, id: '7f1c2f0e-1111-4222-8333-944455556666', username: 'bob', user_id: '2' }
    route('GET', '/api/system/mcp', () => ({
      enabled: true, endpoint: ENDPOINT, tokens: [other], calls_retention_days: 30,
      calls: [{ at: '2026-12-19T08:30:00Z', username: 'bob', token_prefix: 'scp_Ab12', method: 'tools/call', tool: 'get_verdict', project_slug: 'alpha', outcome: 'ok', error_code: null, duration_ms: 12, response_bytes: 300 }],
    }))
    route('PATCH', '/api/system/mcp', () => ({ enabled: false }))
    route('DELETE', `/api/system/mcp/tokens/${other.id}`, () => ({ ok: true }))
    const { container } = await renderApp('/system/mcp', { user: user('admin') })
    expect(container.textContent).toContain('Opérateur au plus')
    const admin = screen.getByTestId('mcp-admin')
    expect(screen.getByTestId('mcp-all').textContent).toContain('bob')
    expect(admin.textContent).toContain('get_verdict')
    expect(admin.textContent).toContain('Conservé 30 jours')

    fireEvent.click(within(admin).getByRole('switch'))
    await settle()
    expect(callsTo('PATCH', '/api/system/mcp')[0]!.body).toEqual({ enabled: false })

    fireEvent.click(btn('Révoquer', screen.getByTestId('mcp-all')))
    await settle()
    fireEvent.click(btn('Révoquer', openDialog('confirm-dialog')))
    await settle()
    expect(callsTo('DELETE', `/api/system/mcp/tokens/${other.id}`)).toHaveLength(1)
  })
})
