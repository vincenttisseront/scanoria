// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Version en ligne comparée aux releases (1.6.18, T9) : « validée » demande une
// preuve, « inconnue » n'est jamais « conforme ».

import { describe, expect, it } from 'vitest'
import { judgeVersion, parseVersion, servedAt, type Announced, type KnownRelease, type VersionReport } from '../../shared/online-version'

const blob = (c: string) => c.repeat(40)
const rel = (tag: string, status: KnownRelease['status'] = 'accepted', files: KnownRelease['files'] = null): KnownRelease =>
  ({ tag, status, files, commit: Buffer.from(tag.padEnd(20, '~')).toString('hex'), scan_id: null, at: null })
const say = (value: string, kind: Announced['kind'] = 'version', from: Announced['from'] = 'address'): Announced => ({ kind, value, from, where: '/version' })
const report = (announced: Announced[] = [], files: Record<string, string> = {}): VersionReport =>
  ({ announced, files: Object.entries(files).map(([url, b]) => ({ url, blob: b })), asked: Object.keys(files).length, complete: true })
const judge = (r: VersionReport, releases: KnownRelease[]) => {
  const v = judgeVersion(r, releases)
  return [v.state, v.release?.tag ?? null, v.by]
}

describe('version annoncée', () => {
  const releases = [rel('v3.0.0', 'refused'), rel('v2.1.0-rc.1'), rel('v2.0.0'), rel('v1.0.0'), rel('v0.9.0', 'unscanned')]
  it.each([
    ['2.0.0', 'announced', 'v2.0.0'], ['v2.0.0', 'announced', 'v2.0.0'], ['release-2.0.0', 'announced', 'v2.0.0'], ['2.0.0+build.7', 'announced', 'v2.0.0'],
    ['2.1.0-rc.1', 'announced', 'v2.1.0-rc.1'], ['1.0.0', 'older', 'v1.0.0'], ['3.0.0', 'refused', 'v3.0.0'], ['0.9.0', 'unscanned', 'v0.9.0'], ['2.0.1', 'unlisted', null],
  ])('%s : %s', (value, state, tag) => {
    expect(judge(report([say(value)]), releases)).toEqual([state, tag, 'announced'])
  })
  it('dernière validée : jamais une pré-version ni une release refusée ; retard compté en releases validées', () => {
    expect(judgeVersion(report([say('1.0.0')]), releases)).toMatchObject({ latest: { tag: 'v2.0.0' }, behind: 1 })
  })
  it('commit reconnu avant le numéro ; commit d\'un autre code dit', () => {
    const v1 = releases[3]!
    expect(judge(report([say('2.0.0'), say(v1.commit.slice(0, 8), 'commit')]), releases)).toEqual(['older', 'v1.0.0', 'announced'])
    expect(judgeVersion(report([say('2.0.0'), say('deadbeef', 'commit')]), releases)).toMatchObject({ state: 'modified', commit_differs: true })
  })
  it('annonce exacte mais fichier changé sur le serveur : modifiée, avec le fichier', () => {
    const r = [rel('v2.0.0', 'accepted', [['public/app.css', blob('a')], ['public/logo.svg', blob('b')]])]
    expect(judgeVersion(report([say('2.0.0')], { '/app.css': blob('c'), '/logo.svg': blob('b') }), r)).toMatchObject({ state: 'modified', compared: 2, changed: ['/app.css'] })
  })
})

describe('fichiers publics', () => {
  const files = (css: string): KnownRelease['files'] => [['web/public/app.css', css], ['web/public/robots.txt', blob('r')]]
  it('identiques et propres à une release : reconnue', () => {
    const r = [rel('v2', 'accepted', files(blob('2'))), rel('v1', 'accepted', files(blob('1')))]
    expect(judge(report([], { '/app.css': blob('2'), '/robots.txt': blob('r') }), r)).toEqual(['validated', 'v2', 'files'])
    expect(judge(report([], { '/app.css': blob('1') }), r)).toEqual(['older', 'v1', 'files'])
  })
  it('annonce confirmée par un fichier : validée ; relevé incomplet ou surtout introuvable : compatible', () => {
    const r = [rel('v2', 'accepted', files(blob('2'))), rel('v1', 'accepted', files(blob('1')))]
    const seen = report([], { '/app.css': blob('2') })
    expect(judge(report([say('2.0')], { '/app.css': blob('2') }), [{ ...r[0]!, tag: 'v2.0' }])).toEqual(['validated', 'v2.0', 'announced'])
    expect(judge({ ...seen, complete: false }, r)).toEqual(['compatible', 'v2', 'files'])
    expect(judge({ ...seen, asked: 3 }, r)).toEqual(['compatible', 'v2', 'files'])
  })
  it('partagés avec une autre release, ou autre release non relevée : compatible seulement', () => {
    const r = [rel('v2', 'accepted', files(blob('2'))), rel('v1', 'refused', files(blob('2')))]
    expect(judge(report([], { '/app.css': blob('2') }), r)).toEqual(['compatible', 'v2', 'files'])
    expect(judge(report([], { '/app.css': blob('2') }), [r[0]!, rel('v1')])).toEqual(['compatible', 'v2', 'files'])
    expect(judge(report([], { '/app.css': blob('2') }), [r[0]!])).toEqual(['compatible', 'v2', 'files'])
  })
  it('un seul fichier différent : modifiée ; aucun en commun : inconnue, jamais conforme', () => {
    const r = [rel('v2', 'accepted', files(blob('2'))), rel('v1', 'accepted', files(blob('1')))]
    expect(judge(report([], { '/app.css': blob('9'), '/robots.txt': blob('r') }), r)).toEqual(['modified', 'v2', 'files'])
    expect(judgeVersion(report([], { '/app.css': blob('9') }), r)).toMatchObject({ state: 'unknown', reason: 'unrelated' })
  })
  it('l\'annonce d\'un composant, sans release : les fichiers décident ; celle d\'une adresse déclarée l\'emporte', () => {
    const r = [rel('v2', 'accepted', files(blob('2'))), rel('v1', 'accepted', files(blob('1')))]
    expect(judge(report([say('14.2.1')], { '/app.css': blob('2') }), r)).toEqual(['validated', 'v2', 'files'])
    expect(judge(report([say('14.2.1', 'version', 'setting')], { '/app.css': blob('2') }), r)).toEqual(['unlisted', null, 'announced'])
  })
  it('rien à comparer : inconnue, avec la raison', () => {
    expect(judgeVersion(report([say('1.0.0')]), [])).toMatchObject({ state: 'unknown', reason: 'no-release' })
    expect(judgeVersion(report(), [rel('v1')])).toMatchObject({ state: 'unknown', reason: 'no-index' })
    expect(judgeVersion(report(), [rel('v1', 'accepted', [])])).toMatchObject({ state: 'unknown', reason: 'no-sign' })
  })
})

it('adresse d\'un fichier public', () => {
  expect(servedAt('webui/public/img/logo.png')).toEqual(['/img/logo.png'])
  expect(servedAt('app/static/css/a.css')).toEqual(['/static/css/a.css', '/css/a.css'])
  expect(servedAt('public/static/a.js')).toEqual(['/static/a.js'])
  expect(servedAt('web/public/a.css')).toEqual(['/a.css'])
  expect(servedAt('public/../a.js')).toEqual([])
  expect(servedAt('src/a.js')).toEqual([])
})

it('relevé hostile : borné, valeurs sans la bonne forme écartées', () => {
  expect(parseVersion(null)).toBeNull()
  expect(parseVersion({ announced: [] })).toBeNull()
  expect(parseVersion({
    announced: [null, { kind: 'version', from: 'page', value: '<script>', where: '/' }, { kind: 'version', from: 'page', value: '1.2.3', where: '//autre.exemple.test' }],
    files: [{ url: '//autre.exemple.test/a', blob: blob('a') }, { url: '/a.css', blob: 'x' }, { url: '/b.css', blob: blob('b') }], asked: -4, complete: 'oui',
  })).toEqual({ announced: [{ kind: 'version', from: 'page', value: '1.2.3', where: '/' }], files: [{ url: '/b.css', blob: blob('b') }], asked: 1, complete: false })
})
