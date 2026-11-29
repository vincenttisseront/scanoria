// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 (0.9, C) : diff construit par la console, contrôles du contrat 46.

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { applyText, buildUnifiedDiff, checkDiff, DiffError, parseDiff } from '../../server/remediation/diff'
import { mapLineByHunks } from '../../server/remediation/verify'

const FILE = ['import subprocess', '', '', 'def archive(name):', '    subprocess.call("tar czf out.tgz " + name, shell=True)', '    return "out.tgz"', ''].join('\n')

describe('buildUnifiedDiff', () => {
  it('produit un diff qui s\'applique exactement', () => {
    const fixed = '    subprocess.call(["tar", "czf", "out.tgz", name])'
    const diff = buildUnifiedDiff('app/run.py', FILE, [{ start: 5, end: 5, lines: [fixed] }])
    const files = checkDiff(diff, 'app/run.py')
    expect(files).toHaveLength(1)
    expect(applyText(FILE, files[0]!.hunks)).toBe(FILE.replace(/ {4}subprocess\.call\(.*\n/, `${fixed}\n`))
  })

  it('garde l\'absence de fin de ligne finale', () => {
    const text = 'a\nb\nc'
    const diff = buildUnifiedDiff('x.txt', text, [{ start: 3, end: 3, lines: ['C'] }])
    expect(diff).toContain('\\ No newline at end of file')
    expect(applyText(text, checkDiff(diff, 'x.txt')[0]!.hunks)).toBe('a\nb\nC')
  })

  it('fusionne les blocs voisins et décale les suivants', () => {
    const text = Array.from({ length: 40 }, (_, i) => `l${i + 1}`).join('\n') + '\n'
    const diff = buildUnifiedDiff('f.txt', text, [
      { start: 2, end: 2, lines: ['A', 'B'] },
      { start: 5, end: 5, lines: ['E'] },
      { start: 30, end: 31, lines: ['Z'] },
    ])
    const [f] = checkDiff(diff, 'f.txt')
    expect(f!.hunks).toHaveLength(2)
    const out = applyText(text, f!.hunks).split('\n')
    expect(out.slice(0, 6)).toEqual(['l1', 'A', 'B', 'l3', 'l4', 'E'])
    expect(out).toContain('Z')
    expect(mapLineByHunks(f!.hunks, 30)).toEqual({ from: 31, to: 31 })
    expect(mapLineByHunks(f!.hunks, 10)).toEqual({ from: 11, to: 11 })
    expect(mapLineByHunks(f!.hunks, 1)).toEqual({ from: 1, to: 1 })
  })

  it('refuse des éditions qui se chevauchent ou sortent du fichier', () => {
    expect(() => buildUnifiedDiff('f', 'a\nb\n', [{ start: 1, end: 2, lines: ['x'] }, { start: 2, end: 2, lines: ['y'] }])).toThrow(DiffError)
    expect(() => buildUnifiedDiff('f', 'a\nb\n', [{ start: 3, end: 3, lines: ['x'] }])).toThrow(DiffError)
    expect(() => buildUnifiedDiff('../f', 'a\n', [{ start: 1, end: 1, lines: ['x'] }])).toThrow(DiffError)
  })
})

interface Case { id: string, diff: string, target: string | null, ok: boolean, code?: string }
const cases = JSON.parse(readFileSync(join(__dirname, '../../../tests/fixtures/patch-cases.json'), 'utf8')) as { cases: Case[] }

describe('contrôles partagés avec scanoria/patch.py (tests/fixtures/patch-cases.json)', () => {
  for (const c of cases.cases) {
    it(c.id, () => {
      if (c.ok) expect(() => checkDiff(c.diff, c.target)).not.toThrow()
      else expect(() => checkDiff(c.diff, c.target)).toThrow(DiffError)
    })
  }
  it('parseDiff lit les en-têtes « a/ » et « b/ »', () => {
    expect(parseDiff('--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n')[0]!.path).toBe('x')
  })
})
