// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Construction de l'application React de la console (migration depuis Vue,
// 1.2.7 et suivantes). Sources dans ui/, sortie dans .ui-dist/ : index.html
// (servi par server/middleware/ui-switch.ts) et assets/ (servi sous /_ui/assets).
// Astryx livre son CSS compilé : aucun plugin StyleX ni Babel n'est nécessaire.

import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url))

export default defineConfig({
  root: here('./ui'),
  base: '/_ui/',
  publicDir: false,
  resolve: {
    alias: {
      '#shared': here('./shared'),
      '#locales': here('./i18n/locales'),
      '#ui': here('./ui/src'),
    },
  },
  oxc: {
    jsx: { runtime: 'automatic', importSource: 'react' },
  },
  build: {
    outDir: here('./.ui-dist'),
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    // Appliance hors ligne : aucune ressource externe, polices comprises.
    assetsInlineLimit: 0,
    // Les textes fr et en sont dans le paquet principal (environ 430 ko compressé
    // avec React et Astryx) : à découper quand la migration sera avancée.
    chunkSizeWarningLimit: 1600,
    rolldownOptions: {
      // Directive « use client » des composants Astryx : sans objet hors rendu serveur.
      onwarn(warning, warn) {
        if (warning.code === 'MODULE_LEVEL_DIRECTIVE') return
        warn(warning)
      },
    },
  },
})
