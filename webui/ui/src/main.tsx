// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Point d'entrée de l'application React de la console : styles d'Astryx,
// thème neutral (décision du 2026-12-13), liens branchés sur le routeur,
// langues, préférences d'affichage et session.

import '@astryxdesign/core/reset.css'
import '@astryxdesign/core/astryx.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import { LayerProvider } from '@astryxdesign/core/Layer'
import { LinkProvider } from '@astryxdesign/core/Link'
import { Theme } from '@astryxdesign/core/theme'
import { themes, defaultThemeSlug } from '../../astryx-themes'
import { App } from './App'
import { I18nProvider } from './lib/i18n'
import { ConsoleLink } from './lib/link'
import { SessionProvider } from './lib/session'
import { DisplayProvider } from './shell/display'

const root = document.getElementById('root')
if (root) {
  createRoot(root).render(
    <StrictMode>
      <BrowserRouter>
        <I18nProvider>
          <DisplayProvider>
            {mode => (
              <Theme theme={themes[defaultThemeSlug]} mode={mode}>
                <LayerProvider>
                  <LinkProvider component={ConsoleLink}>
                    <SessionProvider>
                      <App />
                    </SessionProvider>
                  </LinkProvider>
                </LayerProvider>
              </Theme>
            )}
          </DisplayProvider>
        </I18nProvider>
      </BrowserRouter>
    </StrictMode>,
  )
}
