// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.8 (Q5) : fonction vulnérable d'une CVE cherchée dans l'index du code. Un
// appel relevé relève la priorité ; rien ne la baisse, et une conclusion
// incertaine reste « unknown ».

import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { parseReachSarif, type ReachEntry, type ReachIndex } from '../../server/ai/reach'
import { callOf, canonicalEcosystem, recordVulnerableCalls, type AdvisoryFunctions } from '../../server/findings/vulnerable-call'
import { getFinding, listFindings } from '../../server/findings/triage'
import { applyOsvExport, type OsvLine } from '../../server/intel/veille'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'

const RECORDED = join(import.meta.dirname, '../../../modules/reach-index/tests/recorded.sarif')
const REACH_RESULT = {
  id: 'reach-index', version: '1.0.0', status: 'ok', error: null, image_digest: `sha256:${'a'.repeat(64)}`, feeds: [],
  started_at: '2026-12-25T10:00:00Z', finished_at: '2026-12-25T10:00:05Z', exit_code: 0, outputs: { sarif: 'reach-index/reach.sarif' }, log: null,
}
const entry = (kind: 'import' | 'call', module: string, symbol: string, path = 'src/a', line = 3): ReachEntry => ({ kind, path, line, module, symbol, excerpt: '' })
const index = (languages: string[], entries: ReachEntry[], truncated = false): ReachIndex => ({ languages, files: 3, truncated, entries })
const listed = (pkg: string, names: string[], path = ''): AdvisoryFunctions => ({ source: 'advisory', list: [{ package: pkg, path, names }] })
const quoted = (pkg: string, names: string[]): AdvisoryFunctions => ({ source: 'text', list: [{ package: pkg, path: '', names }] })

describe('fonction vulnérable : rapprochement', () => {
  const go = (names: string[], entries: ReachEntry[], truncated = false) =>
    callOf(index(['go'], entries, truncated), { ecosystem: 'golang', name: 'golang.org/x/text' }, [listed('golang.org/x/text', names, 'golang.org/x/text/language')])

  it('Go : appelée, importée sans appel, jamais importée, index incomplet', () => {
    const lang = 'golang.org/x/text/language'
    const called = go(['Parse', 'Tag.String'], [entry('import', lang, ''), entry('call', lang, `${lang}.Parse`, 'main.go', 9), entry('call', lang, `${lang}.Parse`, 'main_test.go', 2)])
    expect(called).toEqual({
      state: 'called', source: 'advisory', note: null, tests_only: false, functions: [`${lang}.Parse`, `${lang}.Tag.String`],
      locations: [{ path: 'main.go', line: 9, symbol: `${lang}.Parse` }, { path: 'main_test.go', line: 2, symbol: `${lang}.Parse` }],
    })
    expect(go(['Parse'], [entry('import', lang, ''), entry('call', lang, `${lang}.Make`)])).toMatchObject({ state: 'imported', note: null })
    expect(go(['Tag.String'], [entry('import', lang, '')])).toMatchObject({ state: 'unknown', note: 'methods' })
    expect(go(['Parse'], [entry('import', lang, '.')])).toMatchObject({ state: 'unknown', note: 'bulk' })
    expect(go(['Parse'], [entry('import', lang, `${lang}.Parse`)]).state).toBe('called')
    // Un autre paquet du même module n'est pas le paquet visé.
    expect(go(['Parse'], [entry('import', 'golang.org/x/text/unicode', ''), entry('call', 'golang.org/x/text/unicode', 'golang.org/x/text/unicode.Parse')])).toMatchObject({ state: 'not-imported' })
    expect(go(['Parse'], [], true)).toMatchObject({ state: 'unknown', note: 'incomplete' })
    expect(go(['Parse'], [entry('call', lang, `${lang}.Parse`)], true).state).toBe('called')
    expect(go(['Parse'], [entry('call', lang, `${lang}.Parse`, 'a_test.go')])).toMatchObject({ state: 'called', tests_only: true })
    // Aucun symbole : tout le paquet importable est visé, l'importer suffit.
    expect(go([], [entry('import', lang, '')])).toMatchObject({ state: 'called', note: 'package', functions: [`${lang}.*`] })
  })

  it('Rust : fonction réexportée, méthode du bon type, tirets du nom', () => {
    const rust = (names: string[], e: ReachEntry[]) => callOf(index(['rust'], e), { ecosystem: 'crates.io', name: 'ma-caisse' }, [listed('ma-caisse', names)])
    expect(rust(['ma_caisse::io::lire'], [entry('call', 'ma_caisse', 'ma_caisse::lire')]).state).toBe('called')
    expect(rust(['ma_caisse::Flux::fermer'], [entry('call', 'ma_caisse::Flux', 'ma_caisse::Flux::fermer')]).state).toBe('called')
    expect(rust(['ma_caisse::Flux::fermer'], [entry('call', 'ma_caisse::Autre', 'ma_caisse::Autre::fermer')])).toMatchObject({ state: 'unknown', note: 'methods' })
    expect(rust(['ma_caisse::lire'], [entry('call', 'ma_caisse::Autre', 'ma_caisse::Autre::lire')]).state).toBe('imported')
    // Fonction passée en valeur, homonyme d'un autre module, import en bloc, caisse renommée.
    expect(rust(['ma_caisse::io::lire'], [entry('import', 'ma_caisse::io::lire', 'lire')]).state).toBe('called')
    expect(rust(['ma_caisse::io::lire'], [entry('call', 'ma_caisse::hex', 'ma_caisse::hex::lire')])).toMatchObject({ state: 'unknown', note: 'ambiguous' })
    expect(rust(['ma_caisse::lire'], [entry('import', 'ma_caisse::*', '*')])).toMatchObject({ state: 'unknown', note: 'bulk' })
    expect(rust(['ma_caisse::lire'], [entry('import', 'serde', 'serde')])).toMatchObject({ state: 'unknown', note: 'no-import' })
  })

  it('texte d’un avis : conclut « appelée », jamais l’inverse', () => {
    const js = (e: ReachEntry[], a = [quoted('lodash', ['template'])]) => callOf(index(['javascript'], e), { ecosystem: 'npm', name: 'lodash' }, a)
    expect(js([entry('import', 'lodash', '_'), entry('call', 'lodash', 'lodash.template')])).toMatchObject({ state: 'called', source: 'text' })
    expect(js([entry('call', 'autre', 'autre.template')])).toMatchObject({ state: 'unknown', note: 'text' })
    expect(js([entry('call', 'lodash', 'lodash.merge')])).toMatchObject({ state: 'unknown', note: 'text', functions: ['template'] })
    // Une liste tenue par la base prime sur le texte.
    expect(js([entry('call', 'lodash', 'lodash.template')], [quoted('lodash', ['template']), listed('lodash', ['merge'])])).toMatchObject({ state: 'imported', source: 'advisory' })
    const py = (sym: string, name: string) => callOf(index(['python'], [entry('call', 'yaml', sym)]), { ecosystem: 'pypi', name: 'PyYAML' }, [quoted('pyyaml', [name])]).state
    expect([py('yaml.load', 'load'), py('yaml.Loader.load', 'FullLoader.load'), py('yaml.FullLoader.load', 'FullLoader.load')]).toEqual(['called', 'unknown', 'called'])
  })

  it('rien à conclure : aucune liste, autre paquet, code non lu, langage absent', () => {
    const pkg = { ecosystem: 'npm', name: 'lodash' }
    expect(callOf(index(['javascript'], []), pkg, [])).toMatchObject({ state: 'unknown', note: 'no-list', functions: [] })
    expect(callOf(index(['javascript'], []), pkg, [listed('lodash-es', ['merge'])]).note).toBe('no-list')
    expect(callOf(null, pkg, [listed('lodash', ['merge'])])).toMatchObject({ state: 'unknown', note: 'no-index', functions: ['merge'] })
    expect(callOf(index(['go'], []), pkg, [listed('lodash', ['merge'])]).note).toBe('language')
    expect(['golang', 'Go', 'crates.io', 'cargo', 'PyPI', null].map(canonicalEcosystem)).toEqual(['go', 'go', 'cargo', 'cargo', 'pypi', ''])
  })

  it('index réel de reach-index, Rust compris', async () => {
    const real = parseReachSarif(JSON.parse(await readFile(RECORDED, 'utf8')))!
    expect(callOf(real, { ecosystem: 'cargo', name: 'time' }, [listed('time', ['time::now_local'])])).toMatchObject({ state: 'called', locations: [{ path: 'src/main.rs' }] })
    expect(callOf(real, { ecosystem: 'npm', name: 'minimist' }, [quoted('minimist', ['minimist'])]).state).toBe('called')
    expect(callOf(real, { ecosystem: 'golang', name: 'exemple.test/lib' }, [listed('exemple.test/lib', ['Do'], 'exemple.test/lib/parse')]).state).toBe('called')
  })
})

describe.skipIf(!DATABASE_URL)('fonction vulnérable : base (PostgreSQL)', () => {
  let db: TestDatabase
  let scansDir: string
  let projectId: string
  let n = 0
  beforeAll(async () => {
    db = await createTestDatabase()
    scansDir = await mkdtemp(join(tmpdir(), 'scanoria-call-'))
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id)
       VALUES ('app', 'Application', 'git', 'https://forge.exemple.test/app.git', 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`)).rows[0]!.id
  })
  afterAll(async () => {
    await db?.drop()
    if (scansDir) await rm(scansDir, { recursive: true, force: true })
  })

  async function scan(ref: string, sarif: string | null, kind = 'git') {
    const { id, job_id: job } = (await db.pool.query<{ id: string, job_id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at)
       VALUES ($1, $2, 'manual', 50, $3, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', gen_random_uuid(), now())
       RETURNING id, job_id`, [projectId, ++n, ref])).rows[0]!
    const dir = join(scansDir, 'results', job)
    await mkdir(join(dir, 'reach-index'), { recursive: true })
    if (sarif) await writeFile(join(dir, 'reach-index/reach.sarif'), sarif)
    await writeFile(join(dir, 'result.json'), JSON.stringify({
      schema: 1, id: job, scan_id: id, status: 'ok', error: null, started_at: '2026-12-25T10:00:00Z', finished_at: '2026-12-25T10:01:00Z',
      source: { kind, commit: kind === 'git' ? 'a'.repeat(40) : null, history: kind === 'git' ? 'shallow' : 'none', files: 7, bytes: 100, skipped: [] },
      modules: sarif ? [REACH_RESULT] : [],
    }))
    await db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) SELECT $1, id, false FROM findings', [id])
    return id
  }
  async function finding(title: string, ecosystem: string, name: string, vuln: string, extra: Record<string, unknown> = {}) {
    const row: Record<string, unknown> = { tool: 'trivy', rule_id: title, category: 'sca', severity: 'high', title, path: 'lock', package: JSON.stringify({ ecosystem, name, version: '1.0.0', fixed: [] }), vuln_ids: [vuln], ...extra }
    const cols = Object.keys(row)
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, ${cols.join(', ')}) VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), ${cols.map((_, i) => `$${i + 2}`).join(', ')}) RETURNING id`, [projectId, ...cols.map(c => row[c])])).rows[0]!.id
  }

  it('avis importés, conclusion posée, priorité relevée, filtre ; gravité et statut inchangés', async () => {
    const functions = (eco: string, id: string, aliases: string[], source: 'advisory' | 'text', pkg: string, names: string[], path = ''): OsvLine => ({ kind: 'functions', eco, id, aliases, source, list: [{ package: pkg, path, names }] })
    const lines: OsvLine[] = [
      { kind: 'meta', generated_at: '2026-12-25T00:00:00Z', baseline: true, truncated: false, window_days: 7 },
      functions('crates.io', 'RUSTSEC-2026-0001', ['CVE-2026-2001'], 'advisory', 'time', ['time::now_local']),
      functions('Go', 'GO-2026-0001', ['CVE-2026-2002'], 'advisory', 'exemple.test/lib', ['Autre'], 'exemple.test/lib/parse'),
      functions('npm', 'GHSA-lodash', ['CVE-2026-2003'], 'text', 'lodash', ['template']),
    ]
    await applyOsvExport(db.pool, lines)
    await applyOsvExport(db.pool, lines)
    expect((await db.pool.query('SELECT 1 FROM advisory_functions')).rowCount).toBe(3)

    const vu = await finding('a-temps', 'cargo', 'time', 'CVE-2026-2001')
    const go = await finding('b-go', 'golang', 'exemple.test/lib', 'CVE-2026-2002')
    await finding('c-lodash', 'npm', 'lodash', 'CVE-2026-2003')
    await finding('d-autre', 'npm', 'autre', 'CVE-2026-2004')
    await finding('e-code', '', '', 'CVE-2026-2001', { category: 'sast', package: null, vuln_ids: [] })
    const sarif = await readFile(RECORDED, 'utf8')
    const record = (scanId: string) => recordVulnerableCalls(db.pool, { scanId, projectId, scansDir })
    expect(await record(await scan('main', sarif))).toBe(1)
    const f = (await getFinding(db.pool, vu))!
    expect(f).toMatchObject({ severity: 'high', status: 'new', vulnerable_call: { state: 'called', source: 'advisory', locations: [{ path: 'src/main.rs' }] } })
    expect((await getFinding(db.pool, go))!.vulnerable_call?.state).toBe('imported')
    const titles = async (q: Record<string, unknown> = {}) => (await listFindings(db.pool, { limit: 50, offset: 0, view: 'all', ...q })).items.map(x => x.title)
    expect((await titles())[0]).toBe('a-temps')
    expect(await titles({ call: 'called' })).toEqual(['a-temps'])
    expect(await titles({ call: 'imported' })).toEqual(['b-go'])
    expect(await titles({ call: 'not-imported' })).toEqual([])
    expect((await titles({ call: 'unknown' })).sort((a, b) => a.localeCompare(b))).toEqual(['c-lodash', 'd-autre'])

    // Une autre branche sans l'appel, un SBOM : la conclusion reste ; la branche par défaut décide.
    const empty = sarif.replaceAll('time::now_local', 'time::autre')
    await record(await scan('essai', empty))
    expect(await record(await scan('main', null, 'sbom'))).toBe(0)
    expect((await getFinding(db.pool, vu))!.vulnerable_call?.state).toBe('called')
    await record(await scan('main', empty))
    expect((await getFinding(db.pool, vu))!.vulnerable_call?.state).toBe('imported')
    await record(await scan('main', null))
    expect((await getFinding(db.pool, vu))!.vulnerable_call).toMatchObject({ state: 'unknown', note: 'no-index' })
  })
})
