// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Export de la vue des résultats (1.0.12) : cellules CSV (guillemets, formules
// de tableur neutralisées), vue consolidée (outils du groupe recoupé) et JSON.

import { describe, expect, it } from 'vitest'
import { csvCell, findingsCsv, findingsJson, toolsOf } from '../../server/findings/export'
import type { FindingRow } from '../../server/findings/triage'

function row(values: Partial<FindingRow> = {}): FindingRow {
  return {
    id: '00000000-0000-4000-8000-000000000001', project_id: 'p', project_slug: 'demo', project_name: 'Démo',
    fingerprint: 'f', tool: 'trivy', rule_id: 'CVE-2021-44906', category: 'sca', severity: 'critical', native_severity: null,
    title: 'minimist : pollution de prototype', path: 'package-lock.json', start_line: 12, vuln_ids: ['CVE-2021-44906'],
    package: { ecosystem: 'npm', name: 'minimist', version: '1.2.5', fixed: ['1.2.6'] }, malicious: false,
    secret_type: null, secret_state: null, status: 'new', status_until: null, is_new: true,
    first_seen_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z', epss: 0.12, epss_percentile: 0.9,
    kev: false, kev_added: null, origin: 'module', external_source: null, correlation_key: 'k', group: null,
    owners: ['@equipe'], triage_rule_id: null, ...values,
  }
}

describe('export des résultats', () => {
  it('cellule CSV : guillemets doublés, formule neutralisée', () => {
    expect(csvCell('a"b')).toBe('"a""b"')
    expect(csvCell('=HYPERLINK("x")')).toBe('"\'=HYPERLINK(""x"")"')
    for (const c of ['+1', '-1', '@SUM(A1)', '\tx', '\rx']) expect(csvCell(c).startsWith('"\'')).toBe(true)
    expect(csvCell(null)).toBe('""')
    expect(csvCell(3)).toBe('"3"')
  })

  it('vue consolidée : outils du groupe recoupé, triés ; sinon l’outil seul', () => {
    expect(toolsOf(row())).toEqual(['trivy'])
    const grouped = row({ group: { key: 'k', project_id: 'p', confirmations: 2, tools: ['trivy', 'osv-scanner'], size: 2, members: [] } as never })
    expect(toolsOf(grouped)).toEqual(['osv-scanner', 'trivy'])
  })

  it('CSV : BOM, en-tête, une ligne par problème, séparateur au choix', () => {
    const grouped = row({ group: { key: 'k', project_id: 'p', confirmations: 2, tools: ['trivy', 'osv-scanner'], size: 2, members: [] } as never })
    const csv = findingsCsv([grouped], ';')
    expect(csv.startsWith('\uFEFF"project";"severity"')).toBe(true)
    const lines = csv.slice(1).trimEnd().split('\r\n')
    expect(lines).toHaveLength(2)
    expect(lines[1]).toContain('"osv-scanner trivy";"2"')
    expect(lines[1]).toContain('"minimist";"1.2.5";"1.2.6"')
    expect(findingsCsv([row()], ',').split('\r\n')[0]).toContain('"project","severity"')
  })

  it('JSON : vue consolidée, résultats fusionnés listés, analyse et plafond', () => {
    const members = [{ id: 'a', tool: 'trivy', severity: 'critical', status: 'new' }, { id: 'b', tool: 'osv-scanner', severity: 'high', status: 'new' }]
    const grouped = row({ group: { key: 'k', project_id: 'p', confirmations: 2, tools: ['trivy', 'osv-scanner'], size: 2, members } as never })
    const doc = findingsJson({ items: [grouped, row({ id: 'x', group: null })], total: 3, truncated: true }, {
      grouped: true, scan: { id: 's', number: 7, project_slug: 'demo', project_name: 'Démo' }, generatedAt: new Date('2026-12-02T00:00:00Z'),
    }) as { items: Record<string, unknown>[], [k: string]: unknown }
    expect(doc.schema).toBe('scanoria/findings-export/1')
    expect(doc.consolidated).toBe(true)
    expect(doc.scan).toEqual({ id: 's', number: 7, project: 'demo' })
    expect(doc.truncated).toBe(true)
    expect(doc.items[0]!.merged).toHaveLength(2)
    expect(doc.items[0]!.confirmations).toBe(2)
    expect(doc.items[1]!.merged).toBeUndefined()
  })
})
