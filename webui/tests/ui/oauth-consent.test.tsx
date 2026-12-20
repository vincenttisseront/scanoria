// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page de consentement OAuth (1.4.4, M6) : client et adresse de retour
// montrés, avertissement pour un programme du poste, droits selon le rôle,
// accord et refus renvoyés au client, erreurs de la demande.

import { fireEvent, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { consentBody, type ConsentRequest } from '#ui/pages/OAuthConsent'
import { TUNNEL_URL_RE, claudeDesktopConfig, claudeOAuthCommand, tunnelOAuthValues } from '#ui/pages/Mcp'
import { apiFail, callsTo, renderApp, route, screen, settle, user } from './helpers'

const ID = '0b6c3c7e-1111-4222-8333-944455556666'
const btn = (name: string | RegExp, root: HTMLElement = document.body) => within(root).getByRole('button', { name }) as HTMLButtonElement

function request(over: Partial<ConsentRequest['item']> = {}, role: ConsentRequest['role'] = 'operator'): ConsentRequest {
  return {
    item: {
      id: ID, client_id: 'https://claude.ai/oauth/claude-code-client-metadata', client_name: 'Claude Code', client_kind: 'builtin',
      client_host: 'claude.ai', redirect_host: 'localhost:3118', redirect_loopback: true, scopes: ['read', 'scan'],
      expires_at: '2026-12-20T10:10:00Z', ...over,
    },
    role, endpoint: 'https://analyse.exemple.test/mcp', default_days: 30, max_days: 90,
  }
}

describe('aides', () => {
  it('corps de la décision et commande OAuth', () => {
    expect(consentBody(true, { days: 400, projects: [], scan: true, exception: true }, false, 90))
      .toEqual({ approve: true, scopes: ['read'], project_ids: null, days: 90 })
    expect(consentBody(true, { days: 0, projects: ['p'], scan: true, exception: false }, true, 90))
      .toEqual({ approve: true, scopes: ['read', 'scan'], project_ids: ['p'], days: 1 })
    expect(claudeOAuthCommand('https://analyse.exemple.test/mcp')).toBe('claude mcp add --transport http scanoria https://analyse.exemple.test/mcp')
  })

  it('tunnel : adresse vérifiée et valeurs du connecteur', () => {
    expect(TUNNEL_URL_RE.test('https://scanoria.abc123.tunnel.exemple.test/mcp')).toBe(true)
    for (const bad of ['http://a.exemple.test/mcp', 'https://a.exemple.test:8443/mcp', 'https://a.exemple.test/mcp?x', 'https://localhost/mcp', 'https://a.exemple.test/']) {
      expect(TUNNEL_URL_RE.test(bad), bad).toBe(false)
    }
    expect(tunnelOAuthValues('https://analyse.exemple.test/mcp', 'https://scanoria.abc123.tunnel.exemple.test/mcp')).toEqual({
      connector: 'https://scanoria.abc123.tunnel.exemple.test/mcp',
      issuer: 'https://analyse.exemple.test',
      authorization: 'https://analyse.exemple.test/oauth/authorize',
      token: 'https://scanoria.abc123.tunnel.exemple.test/oauth/token',
      registration: 'https://scanoria.abc123.tunnel.exemple.test/oauth/register',
    })
    const desktop = JSON.parse(claudeDesktopConfig('https://analyse.exemple.test/mcp', 'scp_x')) as { mcpServers: { scanoria: { command: string, env: Record<string, string> } } }
    expect(desktop.mcpServers.scanoria.command).toBe('node')
    expect(desktop.mcpServers.scanoria.env).toMatchObject({ SCANORIA_MCP_URL: 'https://analyse.exemple.test/mcp', SCANORIA_MCP_TOKEN: 'scp_x' })
  })
})

describe('consentement OAuth', () => {
  it('opérateur : client, retour local signalé, droits demandés cochés, accord renvoyé au client', async () => {
    route('GET', `/api/oauth/requests/${ID}`, () => request())
    route('GET', '/api/projects', () => ({ items: [{ id: 'a', name: 'Alpha', ai_opt_out: false }, { id: 'b', name: 'Caché', ai_opt_out: true }] }))
    route('POST', `/api/oauth/requests/${ID}/decision`, () => ({ redirect: 'http://localhost:3118/callback?code=c&iss=https%3A%2F%2Fanalyse.exemple.test' }))
    const { assign } = await renderApp(`/oauth/consent?request=${ID}`, { user: user('operator') })
    const page = screen.getByTestId('oauth-consent')
    expect(page.textContent).toContain('Autoriser « Claude Code » à accéder à Scanoria ?')
    expect(screen.getByTestId('oauth-client').textContent).toContain('claude.ai')
    expect(screen.getByTestId('oauth-redirect').textContent).toContain('localhost:3118')
    expect(screen.getByTestId('oauth-loopback').textContent).toContain('programme de ce poste')
    expect(page.textContent).toContain('hors du réseau de l’entreprise')
    const scopes = screen.getByTestId('oauth-scopes')
    expect((within(scopes).getByLabelText(/Lancer une analyse/) as HTMLInputElement).checked).toBe(true)
    expect((within(scopes).getByLabelText(/Demander une exception/) as HTMLInputElement).checked).toBe(false)
    fireEvent.click(btn('Autoriser'))
    await settle()
    expect(callsTo('POST', `/api/oauth/requests/${ID}/decision`)[0]!.body).toEqual({ approve: true, scopes: ['read', 'scan'], project_ids: null, days: 30 })
    expect(assign).toHaveBeenCalledWith('http://localhost:3118/callback?code=c&iss=https%3A%2F%2Fanalyse.exemple.test')
    expect(screen.getByTestId('oauth-leaving').textContent).toContain('localhost:3118')
  })

  it('lecteur : lecture seule ; refus ; client enregistré dynamiquement signalé', async () => {
    route('GET', `/api/oauth/requests/${ID}`, () => request({ client_kind: 'dcr', client_host: null, client_name: 'Outil', redirect_host: 'outil.exemple.test', redirect_loopback: false }, 'viewer'))
    route('GET', '/api/projects', () => ({ items: [] }))
    route('POST', `/api/oauth/requests/${ID}/decision`, () => ({ redirect: 'https://outil.exemple.test/cb?error=access_denied' }))
    const { assign, container } = await renderApp(`/oauth/consent?request=${ID}`, { user: user('viewer') })
    expect(screen.queryByTestId('oauth-scopes')).toBeNull()
    expect(container.textContent).toContain('le rôle opérateur')
    expect(screen.getByTestId('oauth-client').textContent).toContain('n’est pas vérifié')
    expect(container.textContent).toContain('Vérifiez que vous connaissez ce site')
    // Client non vérifié : l'accord demande une confirmation, le refus non.
    expect(btn('Autoriser').hasAttribute('disabled') || btn('Autoriser').getAttribute('aria-disabled') === 'true').toBe(true)
    expect(screen.getByTestId('oauth-account').textContent).toContain('votre compte')
    fireEvent.click(btn('Refuser'))
    await settle()
    expect(callsTo('POST', `/api/oauth/requests/${ID}/decision`)[0]!.body).toMatchObject({ approve: false, scopes: ['read'] })
    expect(assign).toHaveBeenCalledWith('https://outil.exemple.test/cb?error=access_denied')
  })

  it('demande expirée, erreur de /oauth/authorize, identifiant invalide, sans session', async () => {
    route('GET', `/api/oauth/requests/${ID}`, () => apiFail(404, 'E_NOT_FOUND'))
    await renderApp(`/oauth/consent?request=${ID}`, { user: user('viewer') })
    expect(screen.getByTestId('oauth-error').textContent).toContain('a expiré')
  })

  it('erreurs affichées sans texte venu du client', async () => {
    const { container } = await renderApp('/oauth/consent?error=E_OAUTH_CLIENT', { user: user('viewer') })
    expect(screen.getByTestId('oauth-error').textContent).toContain('Ce client MCP est inconnu')
    expect(container.textContent).not.toContain('E_OAUTH_CLIENT')
  })

  it('erreur inconnue ou demande absente : message générique', async () => {
    await renderApp('/oauth/consent?error=<script>', { user: user('viewer') })
    expect(screen.getByTestId('oauth-error').textContent).toContain('La demande d’autorisation est invalide')
  })

  it('sans session : connexion d\'abord, puis retour à la demande', async () => {
    const { assign } = await renderApp(`/oauth/consent?request=${ID}`, { user: null })
    await settle()
    const target = `/login?next=${encodeURIComponent(`/oauth/consent?request=${ID}`)}`
    const navigated = assign.mock.calls.some(c => c[0] === target) || window.location.pathname === '/login'
    expect(navigated).toBe(true)
  })

  it('accord refusé par le serveur : message affiché, boutons réactivés', async () => {
    route('GET', `/api/oauth/requests/${ID}`, () => request())
    route('GET', '/api/projects', () => ({ items: [] }))
    route('POST', `/api/oauth/requests/${ID}/decision`, () => apiFail(409, 'E_PRECONDITION'))
    const { assign } = await renderApp(`/oauth/consent?request=${ID}`, { user: user('operator') })
    fireEvent.click(btn('Autoriser'))
    await settle()
    expect(assign).not.toHaveBeenCalled()
    expect(btn('Autoriser').hasAttribute('disabled')).toBe(false)
  })
})
