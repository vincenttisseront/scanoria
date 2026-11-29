// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 (0.9, chantier C, contrat 46) : comparaison avant / après d'une
// vérification de correctif, sans base ni conteneur. Un résultat déplacé par
// le correctif reste le même ; un résultat nouveau dans un fichier modifié
// refuse le correctif ; hors des fichiers modifiés, rien ne compte.

import { describe, expect, it } from 'vitest'
import { buildUnifiedDiff, checkDiff, parseDiff, DiffError, type LineEdit } from '../../server/remediation/diff'
import { compareFix, mapLineByHunks, unanalysedFiles } from '../../server/remediation/verify'

const FILE = ['import os', '', '', 'def run(cmd):', '    os.system(cmd)', '    return 0', '', '', 'def other(x):', '    eval(x)', ''].join('\n')
const patch = (edits: LineEdit[]) => checkDiff(buildUnifiedDiff('app/run.py', FILE, edits), 'app/run.py')
const spot = (rule: string, line: number | null, path: string | null = 'app/run.py', fingerprint = `${rule}:${line}`) => ({ rule, path, line, fingerprint })

describe('mapLineByHunks', () => {
  const files = patch([{ start: 1, end: 1, lines: ['import os', 'import subprocess'] }, { start: 5, end: 5, lines: ['    subprocess.run([cmd])'] }])
  const h = files[0]!.hunks
  it('ligne avant, dans et après les blocs', () => {
    expect(mapLineByHunks(h, 1)).toEqual({ from: 1, to: 1 })
    // Les deux modifications forment un seul bloc : la ligne remplacée couvre toute la partie changée.
    expect(mapLineByHunks(h, 5)).toEqual({ from: 2, to: 6 })
    expect(mapLineByHunks(h, 10)).toEqual({ from: 11, to: 11 })
  })
  it('insertion pure : la ligne n reste en place, les suivantes sont décalées', () => {
    const ins = [{ oldStart: 3, oldLines: [], newLines: ['x = 1', 'y = 2'], oldEol: true, newEol: true }]
    expect(mapLineByHunks(ins, 3)).toEqual({ from: 3, to: 3 })
    expect(mapLineByHunks(ins, 4)).toEqual({ from: 6, to: 6 })
  })
  it('contexte en queue du bloc : correspondance exacte', () => {
    const tail = [{ oldStart: 4, oldLines: ['a', 'b', 'c'], newLines: ['a', 'B1', 'B2', 'c'], oldEol: true, newEol: true }]
    expect(mapLineByHunks(tail, 4)).toEqual({ from: 4, to: 4 })
    expect(mapLineByHunks(tail, 5)).toEqual({ from: 5, to: 6 })
    expect(mapLineByHunks(tail, 6)).toEqual({ from: 7, to: 7 })
  })
})

describe('compareFix', () => {
  const files = patch([{ start: 1, end: 1, lines: ['import os', 'import subprocess'] }, { start: 5, end: 5, lines: ['    subprocess.run([cmd])'] }])
  const target = spot('B605', 5)
  const before = [target, spot('B307', 10)]

  it('vérifié : la cible a disparu, l\'autre résultat s\'est seulement déplacé', () => {
    const r = compareFix({ target, before, after: [spot('B307', 11, 'app/run.py', 'autre-empreinte')], files })
    expect(r).toMatchObject({ verified: true, reason: 'verified', target: { gone: true }, new_in_changed_files: [], changed_files: ['app/run.py'] })
  })
  it('cible encore présente, par empreinte ou par règle à la ligne correspondante', () => {
    expect(compareFix({ target, before, after: [spot('B605', 99, 'app/run.py', target.fingerprint)], files }).reason).toBe('target-still-present')
    expect(compareFix({ target, before, after: [spot('B605', 6, 'app/run.py', 'x')], files })).toMatchObject({ verified: false, reason: 'target-still-present', target: { gone: false } })
  })
  it('nouveau résultat dans un fichier modifié : refusé ; ailleurs : ignoré', () => {
    expect(compareFix({ target, before, after: [spot('B603', 6, 'app/run.py', 'n')], files }))
      .toMatchObject({ verified: false, reason: 'new-findings', new_in_changed_files: [{ rule: 'B603', path: 'app/run.py', line: 6 }] })
    expect(compareFix({ target, before, after: [spot('B603', 6, 'lib/autre.py', 'n')], files }).verified).toBe(true)
    expect(compareFix({ target, before, after: [spot('B603', null, null, 'n')], files }).verified).toBe(true)
  })
  it('résultat sans ligne : comparé tel quel', () => {
    const t = spot('R1', null)
    expect(compareFix({ target: t, before: [t], after: [spot('R1', null, 'app/run.py', 'y')], files }).reason).toBe('target-still-present')
    expect(compareFix({ target: t, before: [t], after: [spot('R1', 3, 'app/run.py', 'y')], files }).reason).toBe('new-findings')
  })
})

describe('parseDiff et checkDiff : diffs malformés refusés', () => {
  const H = '--- a/app/run.py\n+++ b/app/run.py\n'
  const cases: [string, unknown][] = [
    ['pas du texte', 42],
    ['octet nul', `${H}@@ -1 +1 @@\n-a\n+b\0\n`],
    ['bloc avant l\'en-tête', '@@ -1 +1 @@\n-a\n+b\n'],
    ['+++ manquant', '--- a/app/run.py\n@@ -1 +1 @@\n-a\n+b\n'],
    ['chemin entre guillemets', '--- "a/app/run.py"\n+++ "b/app/run.py"\n@@ -1 +1 @@\n-a\n+b\n'],
    ['en-tête inattendu', '--- x/app/run.py\n+++ y/app/run.py\n@@ -1 +1 @@\n-a\n+b\n'],
    ['ligne de bloc malformée', `${H}@@ -1,2 +1,2 @@\n-a\n?b\n+c\n`],
    ['bloc vide', `${H}@@ -0,0 +0,0 @@\n`],
    ['ligne hors bloc', `${H}@@ -1 +1 @@\n-a\n+b\nhors du bloc\n`],
    ['trop gros', `${H}@@ -1 +1 @@\n-a\n+${'x'.repeat(300_000)}\n`],
  ]
  it.each(cases)('%s', (_name, diff) => {
    expect(() => parseDiff(diff as string)).toThrow(DiffError)
  })
  it('lignes vides entre deux fichiers tolérées', () => {
    expect(parseDiff(`${H}@@ -1 +1 @@\n-a\n+b\n\n`).map(f => f.path)).toEqual(['app/run.py'])
  })
  it('aucune modification ou fichier vidé : refusé', () => {
    expect(() => buildUnifiedDiff('app/run.py', FILE, [])).toThrow(DiffError)
    expect(() => buildUnifiedDiff('app/run.py', 'a', [{ start: 1, end: 1, lines: [] }])).toThrow(DiffError)
  })
})

describe('unanalysedFiles : formes de notification', () => {
  it('message sans texte, emplacement absent', () => {
    const doc = { runs: [{ invocations: [{ toolExecutionNotifications: [{ message: {} }, { locations: [{}] }, null] }] }] }
    expect(unanalysedFiles(doc, ['a.py'])).toEqual([])
  })
})
