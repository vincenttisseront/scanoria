// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (W10) : détection sans IA des releases amont qui parlent de sécurité
// (mots-clés, identifiants d'avis), sujet de la tâche IA, sortie du helper
// revérifiée (lien de release du même dépôt, date, tag) et tâche
// upstream-release (enregistrée, banc d'essai, identifiants limités à ceux
// que citent les notes, texte échappé).

import { describe, expect, it } from 'vitest'
import { detectSecurity, parseUpstreamSubject, upstreamSubject } from '#shared/upstream'
import { entriesOf } from '../../server/veille/upstream'
import { readUpstreamRelease, UpstreamOutput, type UpstreamInput } from '../../server/ai/tasks/upstream'
import { COMPLETION_KINDS, TASKS } from '../../server/ai/tasks'
import { SUITES } from '../../server/ai/testbed'

describe('détection par mots-clés', () => {
  it('mots-clés et identifiants d’avis normalisés', () => {
    const d = detectSecurity('v2.4.1', 'Fix prototype pollution (cve-2026-10001, GHSA-CFGH-2345-wxwx) and a ReDoS in parse(). CVE-2026-10001 again.')
    expect(d.keywords).toEqual(['advisory-id', 'prototype-pollution', 'denial-of-service'])
    expect(d.advisory_ids).toEqual(['CVE-2026-10001', 'GHSA-cfgh-2345-wxwx'])
  })

  it('aucun faux mot : « todos », « securely », « injectable », « dose »', () => {
    expect(detectSecurity('Release 1.0', 'Added todos view; store tokens securely; injectable services; dose calculator; new XSSF reader').keywords).toEqual([])
  })

  it('titre compris, sans identifiant', () => {
    expect(detectSecurity('Security release', 'See below.')).toEqual({ keywords: ['security'], advisory_ids: [] })
  })
})

describe('sujet de la tâche IA', () => {
  it('dépôt validé, tag sans blanc ni contrôle, « @ » permis dans le tag', () => {
    expect(upstreamSubject('github.com/exemple/outil', 'v1.2.3')).toBe('github.com/exemple/outil@v1.2.3')
    expect(parseUpstreamSubject('github.com/exemple/mono@@exemple/pkg@2.0.0')).toEqual({ repo: 'github.com/exemple/mono', tag: '@exemple/pkg@2.0.0' })
    for (const [repo, tag] of [['github.com/Exemple/x', 'v1'], ['gitlab.com/exemple/x', 'v1'], ['github.com/exemple/x', 'v 1'], ['github.com/exemple/x', 'v1\u0007'], ['github.com/exemple/x', 'x'.repeat(129)]]) {
      expect(upstreamSubject(repo!, tag!)).toBeNull()
    }
    expect(parseUpstreamSubject('github.com/exemple/x')).toBeNull()
  })
})

describe('sortie du helper revérifiée', () => {
  it('lien du même dépôt, date ISO, tag valide ; texte borné, contrôles retirés', () => {
    const repo = 'github.com/exemple/outil'
    const ok = { tag: 'v1.0.1', title: 'v1.0.1\u0001', url: 'https://github.com/exemple/outil/releases/tag/v1.0.1', published_at: '2026-12-01T10:00:00Z', text: 'a'.repeat(5000) }
    const out = entriesOf(repo, { entries: [
      ok,
      { ...ok, tag: 'autre', url: 'https://github.com/piege/outil/releases/tag/autre' },
      { ...ok, tag: 'v2', url: 'https://piege.exemple.test/exemple/outil/releases/tag/v2' },
      { ...ok, tag: 'v3', published_at: 'hier' },
      { ...ok, tag: 'v 4' },
      'pas un objet',
    ] })
    expect(out).toEqual([{ tag: 'v1.0.1', title: 'v1.0.1', url: ok.url, published_at: ok.published_at, text: 'a'.repeat(4000) }])
    expect(entriesOf(repo, null)).toEqual([])
    expect(entriesOf(repo, { entries: 'x' })).toEqual([])
  })
})

describe('tâche upstream-release', () => {
  const input: UpstreamInput = {
    repo: 'github.com/exemple/fusion', tag: 'v2.4.1', title: 'v2.4.1', published_at: '2026-11-20', keywords: ['advisory-id'],
    advisory_ids: ['CVE-2026-10001'], notes: 'Fix (CVE-2026-10001).',
  }

  it('enregistrée, sans projet, avec son banc d’essai', () => {
    expect(TASKS['upstream-release']).toBe(readUpstreamRelease)
    expect(COMPLETION_KINDS).toContain('upstream-release')
    expect(readUpstreamRelease.projectScoped).toBe(false)
    expect(SUITES['upstream-release']!.cases.some(c => c.id === 'injected')).toBe(true)
  })

  it('identifiants limités à ceux des notes, texte échappé', () => {
    const out = UpstreamOutput.parse({ verdict: 'security-fix', summary: 'Corrige <b>une</b> faille, voir https://piege.exemple.test', advisory_ids: ['cve-2026-10001', 'CVE-2026-99999'] })
    const f = readUpstreamRelease.finalize(out, input)
    expect(f.advisory_ids).toEqual(['CVE-2026-10001'])
    expect(f.summary).not.toMatch(/<b>|https:\/\/piege/)
    expect(UpstreamOutput.safeParse({ verdict: 'oui', summary: 'x', advisory_ids: [] }).success).toBe(false)
    expect(UpstreamOutput.safeParse({ verdict: 'unclear', summary: 'x', advisory_ids: ['rm -rf'] }).success).toBe(false)
  })
})
