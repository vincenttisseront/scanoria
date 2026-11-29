// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 (0.9, chantier C) : un correctif n'est jamais « vérifié » si le module
// rejoué n'a pas analysé un fichier modifié (erreur de syntaxe introduite,
// exécution en échec) : notifications SARIF lues par unanalysedFiles.

import { describe, expect, it } from 'vitest'
import { unanalysedFiles } from '../../server/remediation/verify'

const run = (invocations: unknown[]) => ({ version: '2.1.0', runs: [{ tool: { driver: { name: 'bandit' } }, results: [], invocations }] })

describe('unanalysedFiles', () => {
  it('rien de signalé : tous les fichiers ont été analysés', () => {
    expect(unanalysedFiles(run([]), ['app/run.py'])).toEqual([])
    expect(unanalysedFiles(run([{ executionSuccessful: true, toolExecutionNotifications: [{ message: { text: 'autre/fichier.py: syntax error' } }] }]), ['app/run.py'])).toEqual([])
  })
  it('notification qui nomme le fichier (texte ou emplacement)', () => {
    expect(unanalysedFiles(run([{ executionSuccessful: true, toolExecutionNotifications: [{ message: { text: 'app/run.py: syntax error while parsing AST' } }] }]), ['app/run.py', 'b.py'])).toEqual(['app/run.py'])
    expect(unanalysedFiles(run([{ toolConfigurationNotifications: [{ message: { text: 'x' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'file:///src/b.py' } } }] }] }]), ['app/run.py', 'b.py'])).toEqual(['b.py'])
  })
  it('exécution en échec : aucun fichier n\'est réputé analysé', () => {
    expect(unanalysedFiles(run([{ executionSuccessful: false }]), ['app/run.py', 'b.py'])).toEqual(['app/run.py', 'b.py'])
  })
  it('document illisible : null', () => {
    expect(unanalysedFiles(null, ['a.py'])).toBeNull()
    expect(unanalysedFiles({ runs: 'x' }, ['a.py'])).toBeNull()
  })
})
