// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Re-corrélation (F3) : un résultat de dépendance sans chemin reprend le
// fichier de verrouillage d'origine du composant ; empreinte inchangée.

import { describe, expect, it } from 'vitest'
import { rekeyLegacy, withSbomPaths } from '../../server/findings/ingest'
import type { ParsedFinding } from '../../server/findings/parse'
import type { Queryable } from '../../server/utils/db'

type Rated = ParsedFinding & { severity: string }
const finding = (over: Partial<Rated>): Rated => ({
  severity: 'high',
  fingerprint: 'f'.repeat(64), tool: 'grype', ruleId: 'GHSA-37g9-w4hg-h9qr-ws', category: 'sca', nativeSeverity: 'label:high',
  title: 't', message: null, path: '', startLine: 1, endLine: 1, snippet: null, cwe: [], vulnIds: ['GHSA-37g9-w4hg-h9qr'],
  package: { ecosystem: 'npm', name: 'ws', version: '8.17.0', fixed: [] }, malicious: false, secretType: null, ...over,
}) as Rated

function fakeDb(components: { ecosystem: string, name: string, version: string | null, paths: string[] }[], rules: Record<string, unknown>[] = []) {
  const calls: unknown[][] = []
  const query = async (sql: string, params: unknown[]) => {
    calls.push(params)
    const rows = sql.includes('triage_rules') ? rules.map(match => ({ match, action: 'false-positive' })) : components
    return { rows, rowCount: rows.length }
  }
  const db = { query } as unknown as Queryable
  return { db, calls }
}

describe('withSbomPaths (re-corrélation)', () => {
  it('reprend le chemin du composant de l\'analyse d\'origine', async () => {
    const { db, calls } = fakeDb([
      { ecosystem: 'PyPI', name: 'ws', version: '8.17.0', paths: ['py/requirements.txt'] },
      { ecosystem: 'npm', name: 'ws', version: '8.17.0', paths: ['webui/package-lock.json'] },
    ])
    const out = await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: 's' }, [finding({}), finding({ path: 'Node.js' }), finding({ package: null })])
    // 1.6.23 : « Node.js » est ce que Trivy écrit à la place d'un fichier quand il lit un SBOM.
    expect(out.map(f => f.path)).toEqual(['webui/package-lock.json', 'webui/package-lock.json', ''])
    expect(out[0]!.fingerprint).toBe('f'.repeat(64))
    expect(calls).toEqual([['s', 'p', ['ws']], ['p']])
  })

  it('version différente : aucun fichier inventé ; analyse ordinaire, résultat déjà situé : aucune requête', async () => {
    const { db, calls } = fakeDb([{ ecosystem: 'npm', name: 'ws', version: '7.0.0', paths: ['x/package-lock.json'] }])
    expect((await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: 's' }, [finding({})]))[0]!.path).toBe('')
    expect((await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: 's' }, [finding({ path: 'Node.js' })]))[0]!.path).toBeNull()
    calls.length = 0
    expect((await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: null }, [finding({ path: 'a.lock' })]))[0]!.path).toBe('a.lock')
    expect(calls).toEqual([])
  })

  it('SBOM écrit par le runner : son nom n\'est pas un chemin du dépôt, sauf dans une analyse ordinaire', async () => {
    const { db } = fakeDb([{ ecosystem: 'npm', name: 'ws', version: '8.17.0', paths: ['webui/package-lock.json'] }])
    const f = finding({ path: 'sbom.cdx.json', package: { ecosystem: null, name: 'ws', version: '8.17.0', fixed: [] } })
    expect((await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: 's' }, [f]))[0]!.path).toBe('webui/package-lock.json')
    expect((await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: null }, [f]))[0]!.path).toBe('sbom.cdx.json')
  })

  it('analyse ordinaire, résultat sans chemin (Dependency-Track) : composants de cette analyse', async () => {
    const { db, calls } = fakeDb([{ ecosystem: 'npm', name: 'ws', version: '8.17.0', paths: ['webui/package-lock.json'] }])
    expect((await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: null }, [finding({})]))[0]!.path).toBe('webui/package-lock.json')
    expect(calls[0]).toEqual(['scan', 'p', ['ws']])
  })

  it('plusieurs emplacements : une règle sur un banc d\'essai ne cache jamais la dépendance livrée', async () => {
    const at = async (paths: string[], rules: Record<string, unknown>[]) => {
      const { db } = fakeDb([{ ecosystem: 'npm', name: 'ws', version: '8.17.0', paths }], rules)
      return (await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: 's' }, [finding({})]))[0]!.path
    }
    const bench = 'modules/a/testbed/package-lock.json'
    expect(await at([bench, 'webui/package-lock.json'], [{ path: 'modules/*/testbed/**' }])).toBe('webui/package-lock.json')
    expect(await at([bench, 'tests/x/package-lock.json'], [{ path: 'modules/*/testbed/**' }])).toBe('tests/x/package-lock.json')
    expect(await at(['tests/x/package-lock.json', 'webui/package-lock.json'], [])).toBe('webui/package-lock.json')
    expect(await at([bench, 'modules/b/testbed/package-lock.json'], [{ path: 'modules/*/testbed/**' }])).toBe(bench)
    // Une règle limitée à un autre outil ou à une autre gravité n'écarte pas ce chemin.
    const app = 'app/package-lock.json'
    expect(await at([bench, app], [{ path: 'modules/**', tool: 'grype' }, { path: 'app/**', tool: 'trivy' }])).toBe(app)
    expect(await at([bench, app], [{ path: 'modules/**' }, { path: 'app/**', severity: ['low'] }])).toBe(app)
  })

  it('chemin hostile du SBOM écarté', async () => {
    const { db } = fakeDb([{ ecosystem: 'npm', name: 'ws', version: '8.17.0', paths: ['../../etc/passwd'] }])
    expect((await withSbomPaths(db, { id: 'scan', project_id: 'p', sbom_source: 's' }, [finding({})]))[0]!.path).toBe('')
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
