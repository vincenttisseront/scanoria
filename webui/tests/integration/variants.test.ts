// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.10 (Q3) : variantes d'un résultat confirmé. Même forme de code, même
// faille sur le même appel, même règle ; jamais le code d'un autre projet.

import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { hashPassword } from '../../server/utils/password'
import { codeShape, keepVariantRule, listVariantOrigins, variantsOf } from '../../server/findings/variants'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'

describe('forme du code', () => {
  it('efface textes, nombres, variables et commentaires, garde les appels', () => {
    const a = codeShape('db.query("SELECT * FROM users WHERE id = " + userId, 10) // lecture')
    expect(a).toEqual(codeShape('conn.query(\'DELETE FROM t WHERE k = \' + key,\n  3)'))
    expect(a.calls).toEqual(['query'])
    expect(codeShape('db.execute("x" + userId, 10)').shape).not.toBe(a.shape)
    expect(codeShape('db.query("x", [userId])').shape).not.toBe(a.shape)
  })
  it('sans appel, vide ou mot du langage : aucune forme', () => {
    for (const s of [null, '', 'const a = b', 'if (a) return b', 'f()']) expect(codeShape(s).shape).toBeNull()
  })
  it('lit chaque langage à sa façon', () => {
    expect(codeShape('if (a > b) lire({ id: x })')).toEqual(codeShape('if (c > d) lire({ id: y })'))
    expect(codeShape('$db->query($a)').shape).not.toBe(codeShape('$db->autre($a)').shape)
    expect(codeShape('#[get("/x")] fn a() { ouvrir(p) }', 'rs').calls).toContain('ouvrir')
    expect(codeShape('# ouvrir(p)\nlire(p)', 'py').calls).toEqual(['lire'])
    expect(codeShape('x = a // lire(p)', 'py').calls).toEqual(['lire'])
  })
  it('extraits hostiles : temps borné sur beaucoup de résultats', () => {
    const start = performance.now()
    for (const s of ['"a\\', '/*', '`', '"', ' #', 'f(']) for (let i = 0; i < 1000; i++) codeShape(s.repeat(1000), i % 2 ? 'py' : 'js')
    expect(performance.now() - start).toBeLessThan(5000)
  })
})

describe.skipIf(!DATABASE_URL)('variantes (PostgreSQL)', () => {
  let db: TestDatabase
  let app: string
  let shop: string
  let old: string
  const project = async (slug: string, archived = false) => (await db.pool.query<{ id: string }>(
    `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id, archived_at)
     VALUES ($1, $1, 'git', 'https://forge.exemple.test/' || $1, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), CASE WHEN $2 THEN now() END) RETURNING id`, [slug, archived])).rows[0]!.id
  let line = 0
  async function finding(projectId: string, title: string, extra: Record<string, unknown> = {}) {
    const row: Record<string, unknown> = { tool: 'opengrep', rule_id: 'sql', category: 'sast', severity: 'high', title, path: 'src/a.ts', start_line: ++line, cwe: ['CWE-89'], snippet: 'db.query("a" + x)', ...extra }
    const cols = Object.keys(row)
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, ${cols.join(', ')}) VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), ${cols.map((_, i) => `$${i + 2}`).join(', ')}) RETURNING id`, [projectId, ...cols.map(c => row[c])])).rows[0]!.id
  }
  beforeAll(async () => {
    db = await createTestDatabase()
    app = await project('app')
    shop = await project('shop')
    old = await project('old', true)
  })
  afterAll(() => db?.drop())

  it('classe les variantes, écarte le même défaut, ne montre jamais le code', async () => {
    expect(await listVariantOrigins(db.pool, null)).toEqual({ items: [], truncated: false })
    const origin = await finding(app, 'origine', { status: 'confirmed', correlation_key: 'a'.repeat(64) })
    await finding(app, 'autre-outil-meme-endroit', { tool: 'sonar-scanner', rule_id: 'S1', start_line: line })
    await finding(app, 'meme-correlation', { correlation_key: 'a'.repeat(64) })
    await finding(app, 'meme-regle', { snippet: 'pool.run(sql)' })
    await finding(app, 'meme-code', { path: 'src/b.js', snippet: 'conn.query(\'b\' + autre)' })
    await finding(app, 'meme-faille', { tool: 'sonar-scanner', rule_id: 'S2', snippet: 'const r = await db.query(q, 1)' })
    await finding(app, 'faille-sans-appel', { tool: 'sonar-scanner', rule_id: 'S3', snippet: 'autre(q, 1)' })
    await finding(app, 'autre-langage', { path: 'a.py' })
    await finding(app, 'cwe-large', { tool: 'bandit', rule_id: 'B1', cwe: ['CWE-20'] })
    await finding(app, 'secret', { category: 'secret', secret_type: 'x' })
    await finding(app, 'corrige', { status: 'fixed' })
    await finding(app, 'faux', { status: 'false-positive' })
    await finding(shop, 'ailleurs')
    const image = await finding(shop, 'image', { status: 'confirmed', tool: 'hadolint', rule_id: 'DL3002', category: 'lint', cwe: [], path: 'Dockerfile', snippet: 'USER root' })
    await finding(shop, 'image-prod', { tool: 'hadolint', rule_id: 'DL3002', category: 'lint', cwe: [], path: 'docker/Dockerfile.prod' })
    expect((await variantsOf(db.pool, image))!.same_project.map(v => [v.title, v.kind])).toEqual([['image-prod', 'rule']])
    await db.pool.query('DELETE FROM findings WHERE id = $1', [image])
    await finding(old, 'archive')

    const d = (await variantsOf(db.pool, origin))!
    expect(d.same_project.map(v => [v.title, v.kind])).toEqual([['meme-code', 'pattern'], ['meme-faille', 'weakness'], ['meme-regle', 'rule']])
    expect(d.other_projects.map(v => [v.title, v.project_name, v.kind])).toEqual([['ailleurs', 'shop', 'pattern']])
    expect(d.judged).toEqual({ confirmed: 0, false_positive: 1 })
    expect(d).toMatchObject({ rules: [], truncated: false, origin: { id: origin, title: 'origine' } })
    expect(JSON.stringify(d)).not.toContain('query')
    const list = await listVariantOrigins(db.pool, app)
    expect(list.items).toMatchObject([{ id: origin, same_project: 3, other_projects: 1, rules: 0 }])
    expect((await listVariantOrigins(db.pool, shop)).items).toEqual([])
    expect(await variantsOf(db.pool, d.same_project[0]!.id)).toBeNull()
  })

  it('règle gardée : résultats comptés, inactive tant qu’aucun profil ne la prend', async () => {
    const origin = await finding(shop, 'eval', { status: 'confirmed', rule_id: 'eval', cwe: ['CWE-95'], snippet: 'eval(x)' })
    const userId = (await db.pool.query<{ id: number }>(`INSERT INTO users (username, password_hash, role) VALUES ('alice', $1, 'admin') RETURNING id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id
    const rs = (await db.pool.query<{ id: string }>(`INSERT INTO rulesets (slug, engine, name) VALUES ('maison', 'opengrep', 'Maison') RETURNING id`)).rows[0]!.id
    const keep = (version: number) => keepVariantRule(db.pool, { findingId: origin, rulesetId: rs, ruleId: 'eval-maison', version, userId })
    await keep(1)
    await keep(2)
    await finding(app, 'garde', { rule_id: 'eval-maison', cwe: [], path: 'x.py' })
    await finding(app, 'fin-de-nom', { rule_id: 'autre.eval-maison', cwe: [] })
    await finding(app, 'homonyme', { tool: 'bandit', rule_id: 'eval-maison', cwe: [] })
    let d = (await variantsOf(db.pool, origin))!
    expect(d.other_projects.map(v => [v.title, v.kind])).toEqual([['garde', 'custom']])
    expect(d.rules).toEqual([{ ruleset_id: rs, name: 'Maison', rule_id: 'eval-maison', version: 2, active: false, open: 1 }])
    expect((await listVariantOrigins(db.pool, shop)).items).toMatchObject([{ id: origin, other_projects: 1, rules: 1 }])
    await db.pool.query(`INSERT INTO profile_rulesets (profile_id, ruleset_id) SELECT id, $1 FROM profiles WHERE slug = 'rapide'`, [rs])
    d = (await variantsOf(db.pool, origin))!
    expect(d.rules[0]!.active).toBe(true)
    // Un résultat supprimé entre-temps : rien n'est gardé, sans erreur.
    await keepVariantRule(db.pool, { findingId: '00000000-0000-4000-8000-000000000000', rulesetId: rs, ruleId: 'x', version: 1, userId })
    expect((await db.pool.query('SELECT 1 FROM variant_rules')).rowCount).toBe(1)
  })
})
