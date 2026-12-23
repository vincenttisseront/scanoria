// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Thème de l'application React : le thème neutral d'Astryx aux couleurs, à la
// police et aux arrondis de la console Vue (teal et slate, app/app.config.ts et
// app/assets/css/main.css), pour qu'une page migrée ne se distingue pas des
// autres. Couples [clair, sombre] repris des variables --ui-* de Nuxt UI.
//
// Après une modification, reconstruire les fichiers générés à côté :
//   npx astryx theme build src/themes/scanoria/scanoriaTheme.ts

import { defineTheme } from '@astryxdesign/core/theme'
import { neutralTheme } from '@astryxdesign/theme-neutral/built'

const slate = {
  50: 'oklch(98.4% 0.003 247.858)',
  100: 'oklch(96.8% 0.007 247.896)',
  200: 'oklch(92.9% 0.013 255.508)',
  300: 'oklch(86.9% 0.022 252.894)',
  400: 'oklch(70.4% 0.04 256.788)',
  500: 'oklch(55.4% 0.046 257.417)',
  700: 'oklch(37.2% 0.044 257.287)',
  800: 'oklch(27.9% 0.041 260.031)',
  900: 'oklch(20.8% 0.042 265.755)',
}
const teal = { 400: 'oklch(77.7% 0.152 181.912)', 500: 'oklch(70.4% 0.14 182.503)' }
const green = { 400: 'oklch(79.2% 0.209 151.711)', 500: 'oklch(72.3% 0.219 149.579)', 700: 'oklch(52.7% 0.154 150.069)' }
const red = { 400: 'oklch(70.4% 0.191 22.216)', 500: 'oklch(63.7% 0.237 25.331)', 700: 'oklch(50.5% 0.213 27.518)' }
const yellow = { 400: 'oklch(85.2% 0.199 91.936)', 500: 'oklch(79.5% 0.184 86.047)', 700: 'oklch(55.4% 0.135 66.442)' }
const blue = { 400: 'oklch(70.7% 0.165 254.624)', 500: 'oklch(62.3% 0.214 259.815)', 700: 'oklch(48.8% 0.243 264.376)' }

const soft = (color: string, percent: number) => `color-mix(in oklab, ${color} ${percent}%, transparent)`

/** Badge « subtle » de Nuxt UI : fond et contour teintés, coins peu arrondis. */
const subtle = (status: string) => ({
  backgroundColor: soft(`var(--color-${status})`, 10),
  color: `var(--color-text-${status})`,
  boxShadow: `inset 0 0 0 1px ${soft(`var(--color-${status})`, 25)}`,
})

const SANS = 'system-ui'
const SANS_FALLBACKS = '-apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'

export const scanoriaTheme = defineTheme({
  name: 'scanoria',
  extends: neutralTheme,

  typography: {
    scale: { base: 14, ratio: 1.2 },
    body: { family: SANS, fallbacks: SANS_FALLBACKS },
    heading: { family: SANS, fallbacks: SANS_FALLBACKS, weights: { 1: 'semibold', 2: 'semibold', 3: 'semibold', 4: 'semibold' } },
    code: { family: 'ui-monospace', fallbacks: 'SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace' },
  },

  tokens: {
    '--color-background-body': ['#ffffff', slate[900]],
    '--color-background-surface': ['#ffffff', slate[900]],
    '--color-background-card': ['#ffffff', slate[900]],
    '--color-background-popover': ['#ffffff', slate[900]],
    '--color-background-muted': [slate[50], slate[800]],
    '--color-background-gray': [slate[100], slate[800]],
    '--color-neutral': [slate[100], slate[800]],

    '--color-accent': [teal[500], teal[400]],
    '--color-accent-muted': [soft(teal[500], 10), soft(teal[400], 10)],
    '--color-on-accent': ['#ffffff', slate[900]],
    '--color-text-accent': [teal[500], teal[400]],
    '--color-icon-accent': [teal[500], teal[400]],

    '--color-text-primary': [slate[700], slate[200]],
    '--color-text-secondary': [slate[500], slate[400]],
    '--color-text-disabled': [slate[400], slate[500]],
    '--color-text-gray': [slate[700], slate[200]],
    '--color-icon-primary': [slate[700], slate[200]],
    '--color-icon-secondary': [slate[400], slate[500]],
    '--color-icon-disabled': [slate[400], slate[500]],

    '--color-border': [slate[200], slate[800]],
    '--color-border-emphasized': [slate[300], slate[700]],
    '--color-border-control': [slate[300], slate[700]],
    '--color-skeleton': [slate[100], slate[800]],

    '--color-success': [green[500], green[400]],
    '--color-text-success': [green[700], green[400]],
    '--color-error': [red[500], red[400]],
    '--color-text-error': [red[700], red[400]],
    '--color-warning': [yellow[500], yellow[400]],
    '--color-text-warning': [yellow[700], yellow[400]],
    '--color-info': [blue[500], blue[400]],
    '--color-text-info': [blue[700], blue[400]],

    '--radius-inner': '0.25rem',
    '--radius-element': '0.375rem',
    '--radius-container': '0.5rem',
  },

  components: {
    'heading': {
      'color:primary': { color: `light-dark(${slate[900]}, #ffffff)` },
      'level:1': { fontSize: '1rem', lineHeight: '1.5rem' },
      'level:2': { fontSize: '1rem', lineHeight: '1.5rem' },
      'level:3': { fontSize: '0.875rem', lineHeight: '1.25rem' },
    },
    'button': { base: { fontWeight: 'var(--font-weight-medium)' } },
    'badge': {
      'base': { borderRadius: 'var(--radius-element)' },
      'variant:neutral': {
        backgroundColor: 'var(--color-background-gray)',
        color: 'var(--color-text-gray)',
        boxShadow: 'inset 0 0 0 1px var(--color-border-emphasized)',
      },
      'variant:success': subtle('success'),
      'variant:warning': subtle('warning'),
      'variant:error': subtle('error'),
      'variant:info': subtle('info'),
    },
    // Menu : titres de catégorie en petites capitales. La casse et les couleurs s'héritent : l'entrée les rétablit.
    'side-nav-section': {
      base: {
        'textTransform': 'uppercase',
        'letterSpacing': '0.05em',
        '--color-text-secondary': `light-dark(${slate[400]}, ${slate[500]})`,
        '--text-supporting-size': '0.625rem',
      },
    },
    'side-nav-item': {
      base: {
        'textTransform': 'none',
        'letterSpacing': 'normal',
        '--color-text-secondary': `light-dark(${slate[500]}, ${slate[400]})`,
        'fontSize': '0.8125rem',
        'fontWeight': 'var(--font-weight-medium)',
        'color': 'var(--color-text-secondary)',
      },
      selected: { color: 'var(--color-text-accent)', backgroundColor: 'var(--color-background-gray)' },
    },
    'table-header-cell': { base: { color: `light-dark(${slate[900]}, #ffffff)`, fontWeight: 'var(--font-weight-semibold)' } },
  },
})
