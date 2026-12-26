// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T7 (1.6.13) : relevé des scripts servis. Adresses et versions viennent de
// l'application testée : tout est revalidé, un script non lu reste compté.

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { onlineFacts } from '../../server/online/facts'
import { parseScripts, unreadScripts } from '../../shared/online-scripts'

const recorded = JSON.parse(readFileSync(new URL('../../../modules/web-scripts/tests/recorded.sarif', import.meta.url), 'utf8')).runs[0].properties.scanoria.online

describe('relevé des scripts servis', () => {
  it('relevé du banc d\'essai lu en entier, accepté du seul module web-scripts', () => {
    const r = parseScripts(recorded.scripts)!
    expect(r.libraries.map(l => [l.name, l.version, l.by, l.third_party])).toEqual([['bootstrap', '3.3.7', 'url', true], ['jquery', '1.12.4', 'content', false]])
    expect(r.libraries[1]!.vulns.flatMap(v => v.ids)).toContain('CVE-2020-11023')
    expect(r.libraries[0]!.fixed_in).toBeNull()
    expect(onlineFacts('web-scripts', recorded)).toEqual([{ kind: 'scripts', data: r }])
    for (const m of ['online-check', 'sslyze', 'zap']) expect(onlineFacts(m, recorded)).toEqual([])
  })

  it('refusé s\'il est mal formé ou démesuré ; caractères cachés retirés', () => {
    const lib = recorded.scripts.libraries[0]
    const bad = (over: object) => parseScripts({ ...recorded.scripts, ...over })
    for (const v of [null, 5, [], {}]) expect(parseScripts(v)).toBeNull()
    expect(bad({ libraries: [{ ...lib, vulns: [{ ids: ['javascript:1'], severity: 'high', summary: '' }] }] })).toBeNull()
    expect(bad({ libraries: Array.from({ length: 61 }, () => lib) })).toBeNull()
    expect(bad({ scripts: [{ path: '/a', state: 'sain' }] })).toBeNull()
    expect(bad({ libraries: [{ ...lib, name: 'boot\u202estrap' }] })?.libraries[0]?.name).toBe('bootstrap')
  })

  it('scripts jamais demandés faute de temps : comptés comme non lus', () => {
    const r = parseScripts({ ...recorded.scripts, scripts_total: 9, states: { unread: 1, partial: 2, unknown: 3, recognised: 1 } })!
    expect(unreadScripts(r)).toBe(5)
  })
})
