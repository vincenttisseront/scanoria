// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Re-corrélation (F3) : un résultat de dépendance sans chemin reprend le
// fichier de verrouillage d'origine du composant ; empreinte inchangée.

import { describe, expect, it } from 'vitest'
import { rekeyLegacy, withSbomPaths } from '../../server/findings/ingest'
import type { ParsedFinding } from '../../server/findings/parse'
import type { Queryable } from '../../server/utils/db'

const finding = (over: Partial<ParsedFinding>): ParsedFinding => ({
  fingerprint: 'f'.repeat(64), tool: 'grype', ruleId: 'GHSA-37g9-w4hg-h9qr-ws', category: 'sca', nativeSeverity: 'label:high',
  title: 't', message: null, path: '', startLine: 1, endLine: 1, snippet: null, cwe: [], vulnIds: ['GHSA-37g9-w4hg-h9qr'],
  package: { ecosystem: 'npm', name: 'ws', version: '8.17.0', fixed: [] }, malicious: false, secretType: null, ...over,
}) as ParsedFinding

function fakeDb(rows: { ecosystem: string, name: string, version: string | null, path: string }[]) {
  const calls: unknown[][] = []
  const query = async (_sql: string, params: unknown[]) => {
    calls.push(params)
    return { rows, rowCount: rows.length }
  }
  const db = { query } as unknown as Queryable
  return { db, calls }
}

describe('withSbomPaths (re-corrélation)', () => {
  it('reprend le chemin du composant de l\'analyse d\'origine', async () => {
    const { db, calls } = fakeDb([
      { ecosystem: 'PyPI', name: 'ws', version: '8.17.0', path: 'py/requirements.txt' },
      { ecosystem: 'npm', name: 'ws', version: '8.17.0', path: 'webui/package-lock.json' },
    ])
    const out = await withSbomPaths(db, { project_id: 'p', sbom_source: 's' }, [finding({}), finding({ path: 'a/b.lock' }), finding({ package: null })])
    expect(out.map(f => f.path)).toEqual(['webui/package-lock.json', 'a/b.lock', ''])
    expect(out[0]!.fingerprint).toBe('f'.repeat(64))
    expect(calls).toEqual([['s', 'p']])
  })

  it('hors re-corrélation, ou version différente : rien ne change, aucune requête', async () => {
    const { db, calls } = fakeDb([{ ecosystem: 'npm', name: 'ws', version: '7.0.0', path: 'x/package-lock.json' }])
    expect((await withSbomPaths(db, { project_id: 'p', sbom_source: null }, [finding({})]))[0]!.path).toBe('')
    expect(calls).toEqual([])
    expect((await withSbomPaths(db, { project_id: 'p', sbom_source: 's' }, [finding({})]))[0]!.path).toBe('')
  })

  it('chemin hostile du SBOM écarté', async () => {
    const { db } = fakeDb([{ ecosystem: 'npm', name: 'ws', version: '8.17.0', path: '../../etc/passwd' }])
    expect((await withSbomPaths(db, { project_id: 'p', sbom_source: 's' }, [finding({})]))[0]!.path).toBe('')
  })
})

describe('rekeyLegacy (G19, empreinte de Grype changée en 1.1.5)', () => {
  it('ne requête que pour les résultats qui ont une ancienne empreinte différente', async () => {
    const { db, calls } = fakeDb([])
    expect(await rekeyLegacy(db, 'p', [{ fingerprint: 'a' }, { fingerprint: 'b', legacyFingerprint: 'b' }])).toBe(0)
    expect(calls).toEqual([])
    await rekeyLegacy(db, 'p', [{ fingerprint: 'new', legacyFingerprint: 'old' }])
    expect(calls).toEqual([['p', JSON.stringify([{ old: 'old', new: 'new' }])]])
  })
})
