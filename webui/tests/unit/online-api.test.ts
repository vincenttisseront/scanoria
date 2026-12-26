// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T5 (1.6.16) : relevé des tests d'API. Chemins et noms viennent de l'application
// testée ou du dépôt : tout est revalidé avant d'être gardé.

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { onlineFacts } from '../../server/online/facts'
import { parseApi } from '../../shared/online-api'

const recorded = JSON.parse(readFileSync(new URL('../../../modules/schemathesis/tests/recorded.sarif', import.meta.url), 'utf8')).runs[0].properties.scanoria.online

describe('relevé des tests d\'API', () => {
  it('relevé du banc d\'essai, accepté du seul module schemathesis', () => {
    const r = parseApi(recorded.api)!
    expect(r).toMatchObject({ source: { kind: 'online', path: '/openapi.json' }, served: true, mode: 'read-only', complete: true, total: 3, states: { tested: 2, write: 1 } })
    expect(r.items.find(o => o.method === 'POST')).toMatchObject({ state: 'write', failures: [] })
    expect(onlineFacts('schemathesis', recorded)).toEqual([{ kind: 'api', data: r }])
    for (const m of ['online-check', 'web-scripts', 'zap']) expect(onlineFacts(m, recorded)).toEqual([])
  })

  it('refusé s\'il est mal formé ou démesuré ; caractères cachés retirés', () => {
    const op = recorded.api.items[0]
    const items = (...v: object[]) => parseApi({ ...recorded.api, items: v })
    for (const v of [null, 5, [], {}]) expect(parseApi(v)).toBeNull()
    expect(items({ ...op, state: 'saine' })).toBeNull()
    expect(items({ ...op, method: 'GET <b>' })).toBeNull()
    expect(items({ ...op, failures: ['autre'] })).toBeNull()
    expect(items(...Array.from({ length: 201 }, () => op))).toBeNull()
    expect(items({ ...op, path: '/a\u202eb' })?.items[0]?.path).toBe('/ab')
  })
})
