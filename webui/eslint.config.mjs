// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront

import withNuxt from './.nuxt/eslint.config.mjs'

export default withNuxt(
  {
    // astryx-themes.ts et fichiers voisins du thème : générés par `astryx theme`, à ne pas modifier.
    ignores: ['.output/**', '.nuxt/**', '.ui-dist/**', 'node_modules/**', 'coverage/**', 'astryx-themes.ts', 'src/themes/*/*.d.ts', 'src/themes/*/scanoria.js'],
  },
  {
    rules: {
      'no-alert': 'error',
      'no-eval': 'error',
      'vue/no-v-html': 'error',
    },
  },
)
