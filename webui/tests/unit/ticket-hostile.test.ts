// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Tickets face à du contenu hostile (0.9, chantier B ; corpus de
// tests/b42-tickets.sh dans B42_CORPUS, sinon un corpus réduit intégré) :
//   - texte d'outil ou rédaction IA hostile → ticket neutralisé, dans une forge
//     (sanitizeForForge, une seule fois) comme dans Jira (balisage échappé) ;
//   - secrets → jamais leur valeur, ni dans le titre ni dans la description ;
//   - réponses Jira piégées (taille, redirection, JSON invalide, autre projet,
//     clé injectée) → refusées, sans appel vers une autre origine.

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { setForgeTransport } from '../../server/forges/http'
import { sanitizeForForge } from '../../server/forges/sanitize'
import { jiraFromMarkdown } from '../../server/tickets/jira-markup'
import { jiraClient } from '../../server/tickets/jira'
import { renderTicket, type TicketFinding } from '../../server/tickets/render'
import { fakeToken } from '../helpers/fake-forge'

interface TextCase { label: string, text: string }
interface SecretCase { label: string, value: string, title: string, message: string }
interface JiraCase { label: string, op: 'create' | 'get' | 'search', status: number, headers?: Record<string, string>, body?: string, bodyRepeat?: { chunk: string, times: number } }
interface Corpus { texts: TextCase[], secrets: SecretCase[], jira: JiraCase[] }

const CONSOLE = 'https://analyse.exemple.test'

function builtin(): Corpus {
  const v = ['AKIA', 'Q'.repeat(16)].join('')
  return {
    texts: [
      { label: 'script', text: '<script>alert(1)</script> @admin #1' },
      { label: 'image Jira', text: '!https://piege.exemple.test/p.png! [~admin] {color:red}x{color}' },
    ],
    secrets: [{ label: 'clé AWS', value: v, title: `Clé ${v}`, message: `aws=${v}` }],
    jira: [
      { label: 'JSON invalide', op: 'create', status: 201, body: '{"key":' },
      { label: 'redirection vers une autre origine', op: 'get', status: 302, headers: { location: 'https://piege.exemple.test/x' } },
    ],
  }
}

const corpus: Corpus = process.env.B42_CORPUS ? JSON.parse(readFileSync(join(process.env.B42_CORPUS, 'corpus.json'), 'utf8')) as Corpus : builtin()

const finding = (patch: Partial<TicketFinding>): TicketFinding => ({
  id: '11111111-2222-4333-8444-555555555555', project_id: '99999999-8888-4777-8666-555555555555', fingerprint: 'ab'.repeat(32),
  tool: 'semgrep', rule_id: 'regle', category: 'sast', severity: 'high', title: 'Titre', message: null, path: 'src/a.ts', start_line: 1,
  cwe: [], vuln_ids: [], package: null, secret_type: null, malicious: false, owners: [], ...patch,
})

/** Aucune construction active d'une forge (Markdown neutralisé) : ni HTML, ni image, ni mention, ni lien hors liste. */
function inertMarkdown(md: string): boolean {
  return !/<[a-z!/]/i.test(md) && !md.includes('![') && !/(^|[^\u200B\u2060\\\w])@[a-z]/i.test(md) && !/\]\((?!https:\/\/analyse\.exemple\.test|https:\/\/cwe\.mitre\.org|https:\/\/osv\.dev|https:\/\/nvd\.nist\.gov)/.test(md)
}
/** Aucune construction active de Jira : macro, image, mention, lien hors liste, tableau. */
function inertJira(t: string): boolean {
  // Constructions produites par le balisage lui-même : monospace et bloc sans mise en forme.
  const own = t.replace(/\{noformat\}/g, '').replace(/\{\{|\}\}/g, '')
  const unescaped = (re: string) => new RegExp(`(^|[^\\\\])${re}`).test(own)
  return !unescaped('\\{') && !unescaped('!') && !unescaped('\\[~') && !unescaped('\\|(?=https?:\\/\\/(?!analyse\\.exemple\\.test))') && !/hxxps?:\/\/[^\s]*\.(?!\])/.test(t.replace(/\[\.\]/g, ''))
}

describe('textes hostiles', () => {
  it.each(corpus.texts)('$label : neutralisé dans une forge et dans Jira', ({ text }) => {
    for (const f of [finding({ title: text, message: text }), finding({ tool: text, rule_id: text, path: text, owners: [text] })]) {
      const d = renderTicket(f, { locale: 'fr', consoleUrl: CONSOLE })
      expect(d.title).not.toMatch(/[\n\r]/)
      expect(inertMarkdown(sanitizeForForge(d.body, { consoleUrl: CONSOLE }))).toBe(true)
      expect(inertJira(jiraFromMarkdown(d.body, { consoleUrl: CONSOLE }))).toBe(true)
    }
    const ai = renderTicket(finding({}), { locale: 'en', consoleUrl: CONSOLE, ai: { title: text, context: text, risk: text, fix: text, model: text, digest: `sha256:${'0'.repeat(64)}` } })
    expect(inertMarkdown(sanitizeForForge(ai.body, { consoleUrl: CONSOLE }))).toBe(true)
    expect(inertJira(jiraFromMarkdown(ai.body, { consoleUrl: CONSOLE }))).toBe(true)
  })
})

describe('secrets', () => {
  it.each(corpus.secrets)('$label : jamais la valeur', ({ value, title, message }) => {
    const d = renderTicket(finding({ category: 'secrets', tool: 'gitleaks', secret_type: 'generic', title, message }), { locale: 'fr', consoleUrl: CONSOLE })
    for (const out of [d.title, d.body, sanitizeForForge(d.body, { consoleUrl: CONSOLE }), jiraFromMarkdown(d.body, {})]) {
      expect(out).not.toContain(value)
      expect(out.replace(/\\/g, '')).not.toContain(value)
    }
  })
})

describe('réponses Jira piégées', () => {
  afterEach(() => setForgeTransport())
  it.each(corpus.jira)('$label : refusée', async (c) => {
    const urls: string[] = []
    setForgeTransport(async (url) => {
      urls.push(url)
      const body = c.bodyRepeat ? c.bodyRepeat.chunk.repeat(c.bodyRepeat.times) : (c.body ?? null)
      return new Response(c.status === 204 || (c.status >= 300 && c.status < 400) ? null : body, { status: c.status, headers: { 'content-type': 'application/json', ...c.headers } })
    })
    const client = jiraClient({ base_url: 'https://jira.exemple.test', token: fakeToken(), project: 'SEC', consoleUrl: CONSOLE })
    const run = c.op === 'create' ? client.create({ title: 'T', body: 'b' }) : c.op === 'get' ? client.get('SEC-1') : client.search('scnf0123456789abcdef')
    let result: unknown
    let failed = false
    try {
      result = await run
    }
    catch {
      failed = true
    }
    // Refusée : erreur, ou rien d'utilisable (aucun ticket d'un autre projet).
    expect(failed || result === null || (Array.isArray(result) && result.length === 0)).toBe(true)
    expect(urls.every(u => u.startsWith('https://jira.exemple.test/'))).toBe(true)
  })
})
