// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aide de l'interface (1.1) : chaque aide d'erreur a ses textes dans les deux
// langues, et chaque lien vers la documentation embarquée vise une section
// qui existe ; chaque terme du glossaire est traduit.

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import fr from '../../i18n/locales/fr'
import en from '../../i18n/locales/en'
import { ERROR_HELP } from '../../app/utils/error-help'
import { GLOSSARY_TERMS } from '../../app/utils/glossary'
import { splitMarkdown } from '../../server/assistant/docs'

type Tree = { [k: string]: string | Tree }
const get = (tree: Tree, path: string): unknown => path.split('.').reduce<unknown>((n, k) => (n as Tree | undefined)?.[k], tree)
const DOCS = fileURLToPath(new URL('../../../docs/', import.meta.url))

describe('aide des erreurs', () => {
  it('chaque code a sa cause et son action en français et en anglais', () => {
    for (const code of Object.keys(ERROR_HELP)) {
      for (const locale of [fr, en] as Tree[]) {
        expect(get(locale, `errorHelp.codes.${code}.cause`), code).toBeTypeOf('string')
        expect(get(locale, `errorHelp.codes.${code}.action`), code).toBeTypeOf('string')
      }
    }
    expect(Object.keys((fr as Tree & { errorHelp: { codes: Tree } }).errorHelp.codes).sort()).toEqual(Object.keys(ERROR_HELP).sort())
  })

  it('chaque lien de documentation vise une section existante', () => {
    for (const [code, ref] of Object.entries(ERROR_HELP)) {
      if (!ref.doc) continue
      const [file, anchor] = ref.doc.split('#')
      const sections = splitMarkdown(file!, readFileSync(`${DOCS}${file}`, 'utf8'))
      expect(sections.some(s => s.anchor === anchor), `${code} → ${ref.doc}`).toBe(true)
    }
  })

  it('aucune commande ne demande de secret ni ne modifie l’appliance', () => {
    for (const ref of Object.values(ERROR_HELP)) {
      if (ref.command) expect(ref.command).toMatch(/^sudo (journalctl|systemctl status) /)
    }
  })
})

describe('glossaire', () => {
  it('chaque terme a un nom, une définition courte et une explication', () => {
    for (const id of GLOSSARY_TERMS) {
      for (const locale of [fr, en] as Tree[]) {
        for (const part of ['term', 'short', 'long']) expect(get(locale, `glossary.terms.${id}.${part}`), `${id}.${part}`).toBeTypeOf('string')
      }
    }
  })
})
