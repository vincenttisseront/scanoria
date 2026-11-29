// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I21 (0.9) : documentation embarquée découpée en sections et recherche
// lexicale hors ligne (BM25), ancres stables, noms de fichiers stricts.

import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { buildIndex, docsDir, docUrl, findSection, searchDocs, slugify, splitMarkdown, tokenize, DOC_FILE_RE } from '../../server/assistant/docs'
import { docCandidates, vulnIdsIn } from '../../server/assistant/context'

const dir = mkdtempSync(join(tmpdir(), 'scanoria-docs-'))
writeFileSync(join(dir, 'GUIDE.md'), [
  '# Guide', 'Introduction générale.', '',
  '## Connecteur Ollama', 'Le connecteur Ollama externe est activé une fois ; le helper ouvre nftables.', '',
  '```sh', '# pas un titre', '```', '',
  '## Connecteur Ollama', 'Deuxième section au même titre.', '',
  '### Sauvegardes', `${'Sauvegarde chiffrée. '.repeat(120)}`,
].join('\n'))
writeFileSync(join(dir, 'notes.txt'), 'ignoré')
writeFileSync(join(dir, '..hidden.md'), 'ignoré')
mkdirSync(join(dir, 'SOUS.md'))

afterAll(() => rmSync(dir, { recursive: true, force: true }))

describe('documentation embarquée', () => {
  it('sections par titre, blocs de code respectés, ancres uniques, découpe des longues sections', () => {
    const s = splitMarkdown('GUIDE.md', [
      '# Guide', 'Intro', '## A', 'texte', '```', '## pas un titre', '```', '## A', 'bis',
    ].join('\n'))
    expect(s.map(x => x.anchor)).toEqual(['guide', 'a', 'a-1'])
    expect(s[1]!.text).toContain('## pas un titre')
    const idx = buildIndex(dir)
    expect(idx.sections.every(x => x.file === 'GUIDE.md')).toBe(true)
    expect(idx.sections.some(x => /^sauvegardes\.1$/.test(x.anchor))).toBe(true)
    expect(findSection(idx, 'GUIDE.md', 'connecteur-ollama')!.text).toContain('nftables')
    expect(findSection(idx, 'GUIDE.md', 'absent')).toBeNull()
    expect(docUrl({ file: 'GUIDE.md', anchor: 'a-1' })).toBe('/docs/GUIDE.md#a-1')
  })

  it('recherche lexicale : sans accents, mots vides écartés, pertinence', () => {
    expect(tokenize('Le connecteur et les Sauvegardés')).toEqual(['connecteur', 'sauvegardes'])
    expect(slugify('Été : réseau & TLS')).toBe('ete-reseau-tls')
    expect(slugify('***')).toBe('section')
    const idx = buildIndex(dir)
    const hits = searchDocs(idx, 'Comment activer le connecteur ollama ?', 3)
    expect(hits[0]!.anchor).toBe('connecteur-ollama')
    expect(searchDocs(idx, 'les et des', 3)).toEqual([])
    expect(searchDocs(buildIndex(null), 'ollama', 3)).toEqual([])
    const cands = docCandidates(idx, 'sauvegarde chiffrée', 'docs')
    expect(cands[0]).toMatchObject({ kind: 'doc', ref: expect.stringMatching(/^GUIDE\.md#sauvegardes/), url: expect.stringMatching(/^\/docs\/GUIDE\.md#/) })
  })

  it('noms de fichiers stricts et dossier de la documentation', () => {
    expect(DOC_FILE_RE.test('ARCHITECTURE.md')).toBe(true)
    for (const bad of ['../x.md', '.x.md', 'a/b.md', 'x.txt']) expect(DOC_FILE_RE.test(bad)).toBe(false)
    expect(docsDir({ NUXT_DOCS_DIR: dir })).toBe(dir)
    expect(docsDir({ NUXT_DOCS_DIR: join(dir, 'absent') })).not.toBe(join(dir, 'absent'))
  })

  it('identifiants d\'avis tirés de la question', () => {
    expect(vulnIdsIn('cve-2021-44228 et GHSA-jfh8-c2jp-5v3q, puis CVE-2021-44228')).toEqual(['CVE-2021-44228', 'GHSA-JFH8-C2JP-5V3Q'])
    expect(vulnIdsIn('rien')).toEqual([])
  })
})
