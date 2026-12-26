// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T6 (1.6.15) : relevé des sessions et des droits. Adresses et noms viennent de
// l'application testée : tout est revalidé avant d'être gardé.

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { onlineFacts } from '../../server/online/facts'
import { parseAccess } from '../../shared/online'
import { parseRoles } from '../../shared/online-roles'

const recorded = JSON.parse(readFileSync(new URL('../../../modules/roles-check/tests/recorded.sarif', import.meta.url), 'utf8')).runs[0].properties.scanoria.online

describe('relevé des sessions et des droits', () => {
  it('relevé du banc d\'essai, accepté du seul module roles-check', () => {
    const r = parseRoles(recorded.roles)!
    expect(r).toMatchObject({ rights: 'lower', second: true, held: null, items: [{ path: '/admin/comptes.html', state: 'public', of: 'first' }] })
    expect(onlineFacts('roles-check', recorded)).toEqual([{ kind: 'roles', data: r }])
    for (const m of ['online-check', 'web-scripts', 'zap']) expect(onlineFacts(m, recorded)).toEqual([])
  })

  it('refusé s\'il est mal formé ou démesuré ; caractères cachés retirés', () => {
    const page = recorded.roles.items[0]
    const items = (...v: object[]) => parseRoles({ ...recorded.roles, items: v })
    for (const v of [null, 5, [], {}]) expect(parseRoles(v)).toBeNull()
    expect(items({ ...page, state: 'sain' })).toBeNull()
    expect(items({ ...page, path: 'https://ailleurs.exemple.test/' })).toBeNull()
    expect(items(...Array.from({ length: 201 }, () => page))).toBeNull()
    expect(items({ ...page, path: '/ad\u202emin' })?.items[0]?.path).toBe('/admin')
    expect(parseRoles({ ...recorded.roles, signed_out: 'ok' })).toBeNull()
  })

  it('échec de connexion du second compte reconnu, toute autre valeur ignorée', () => {
    expect(parseAccess({ state: 'login-failed', reason: 'captcha', account: 2 })?.account).toBe(2)
    expect(parseAccess({ state: 'login-failed', reason: 'captcha', account: 'x' })?.account).toBeNull()
  })
})
