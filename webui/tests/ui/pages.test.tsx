// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Pages migrées vers React en 1.2.7 : À propos (publique) et Glossaire.

import { fireEvent } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { GLOSSARY_TERMS } from '#shared/glossary'
import { apiFail, renderApp, route, screen, settle, user } from './helpers'

const ABOUT = {
  product: 'Scanoria',
  version: '0.1.0',
  license: 'AGPL-3.0-or-later',
  copyright: 'Copyright (C) 2026 Vincent Tisseront',
  license_url: 'https://www.gnu.org/licenses/agpl-3.0.html',
  source_url: 'https://github.com/exemple/scanoria/tree/v0.1.0',
  repository_url: 'https://github.com/exemple/scanoria',
}

describe('à propos', () => {
  it('licence, copyright et lien vers le code source de la version installée', async () => {
    route('GET', '/api/about', () => ABOUT)
    const { container } = await renderApp('/system/about')
    expect(container.textContent).toContain('AGPL-3.0-or-later')
    expect(container.textContent).toContain('Copyright (C) 2026 Vincent Tisseront')
    expect(container.textContent).toContain('Code source de la version 0.1.0')
    expect(container.querySelector(`a[href="${ABOUT.source_url}"]`)).not.toBeNull()
    expect(container.querySelector(`a[href="${ABOUT.license_url}"]`)).not.toBeNull()
    expect(container.querySelector('[data-testid="about-data-notices"]')?.textContent).toContain('EPSS, FIRST.org')
    expect(document.title).toBe('À propos et licence · Scanoria')
  })

  it('dépôt d’origine inconnu : avertissement (anglais)', async () => {
    route('GET', '/api/about', () => ({ ...ABOUT, source_url: null }))
    const { container } = await renderApp('/system/about', { locale: 'en', user: user('viewer', { locale: 'en' }) })
    expect(container.textContent).toContain('About and license')
    expect(container.textContent).toContain('update-source.json')
  })

  it('publique : affichée sans session, sans menu', async () => {
    route('GET', '/api/about', () => ABOUT)
    const { container, assign } = await renderApp('/system/about', { user: null })
    expect(container.textContent).toContain('AGPL-3.0-or-later')
    expect(screen.queryByRole('navigation')).toBeNull()
    expect(assign).not.toHaveBeenCalled()
  })

  it('erreur de l’API : message générique', async () => {
    route('GET', '/api/about', () => apiFail(500, 'E_INTERNAL'))
    const { container } = await renderApp('/system/about')
    expect(container.textContent).toContain('Une erreur est survenue. Réessayez.')
  })
})

describe('glossaire', () => {
  it('liste chaque terme et se filtre, sans tenir compte des accents', async () => {
    const { container } = await renderApp('/help/glossary')
    expect(container.querySelectorAll('[data-testid^="term-"]').length).toBe(GLOSSARY_TERMS.length)
    const input = screen.getByRole('textbox', { name: 'Filtrer les termes' })
    fireEvent.change(input, { target: { value: 'exploit' } })
    await settle()
    const shown = Array.from(container.querySelectorAll('[data-testid^="term-"]')).map(e => e.id)
    expect(shown).toContain('kev')
    expect(shown).not.toContain('sarif')
    fireEvent.change(input, { target: { value: 'zzzz-aucun' } })
    await settle()
    expect(container.textContent).toContain('Aucun terme ne correspond.')
  })

  it('exige une session : renvoie vers la connexion avec « next »', async () => {
    const { assign } = await renderApp('/help/glossary', { user: null })
    expect(assign).toHaveBeenCalledWith('/login?next=%2Fhelp%2Fglossary')
  })

  it('mot de passe à changer : renvoie vers « Mon compte »', async () => {
    const { assign } = await renderApp('/help/glossary', { user: user('viewer', { must_change_password: true }) })
    expect(assign).toHaveBeenCalledWith('/account')
  })
})
