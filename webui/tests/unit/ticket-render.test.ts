// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contenu des tickets (0.9, chantier B : H9, I26) : faits du résultat, jamais
// la valeur d'un secret, rédaction IA marquée avec modèle et empreinte, repère
// de déduplication, et balisage Jira neutralisé (équivalent de
// sanitizeForForge).

import { describe, expect, it } from 'vitest'
import { findingLink, findingMarker, renderTicket, standardTitle, ticketComments, type TicketFinding } from '../../server/tickets/render'
import { jiraFromMarkdown, MAX_JIRA_TEXT } from '../../server/tickets/jira-markup'
import { sanitizeForForge } from '../../server/forges/sanitize'

const CONSOLE = 'https://analyse.exemple.test'
/** Texte lu sans les échappements Markdown du rendu. */
const plain = (md: string) => md.replace(/\\(.)/g, '$1')
// Valeur factice construite à l'exécution (gitleaks analyse tout l'historique).
const SECRET = ['ghp', '_', 'Z'.repeat(8), '9'.repeat(8), 'Q'.repeat(20)].join('')

const base: TicketFinding = {
  id: '11111111-2222-3333-4444-555555555555',
  project_id: '99999999-8888-7777-6666-555555555555',
  fingerprint: 'ABCDEF0123456789abcdef0123456789ffff',
  tool: 'osv-scanner',
  rule_id: 'GHSA-xxxx-yyyy-zzzz',
  category: 'sca',
  severity: 'high',
  title: 'Prototype pollution dans lodash',
  message: 'lodash 4.17.0 est vulnérable',
  path: 'app/package-lock.json',
  start_line: 12,
  cwe: ['CWE-1321'],
  vuln_ids: ['CVE-2020-8203'],
  package: { ecosystem: 'npm', name: 'lodash', version: '4.17.0', fixed: ['4.17.19'] },
  secret_type: null,
  malicious: false,
  owners: ['@equipe-front', 'alice'],
}

describe('gabarit standard', () => {
  it('faits, lien console, propriétaires, repère, correction déduite', () => {
    const r = renderTicket(base, { locale: 'fr', consoleUrl: CONSOLE })
    const d = { ...r, body: plain(r.body) }
    expect(d.aiDrafted).toBe(false)
    expect(d.title).toBe(standardTitle(base))
    expect(d.title).toContain('[high]')
    expect(d.body).toContain('osv-scanner')
    expect(d.body).toContain('app/package-lock.json:12')
    expect(d.body).toContain('lodash')
    expect(d.body).toContain('4.17.19')
    expect(d.body).toContain('equipe-front')
    expect(d.body).toContain(findingLink(CONSOLE, base)!)
    expect(d.body).toContain(findingMarker(base.fingerprint))
    expect(findingMarker(base.fingerprint)).toMatch(/^scnf[0-9a-f]{32}$/)
    expect(renderTicket(base, { locale: 'en', consoleUrl: null }).body).not.toContain('/findings?')
  })

  it('secret : jamais la valeur, ni le message, ni l\'extrait', () => {
    const f: TicketFinding = { ...base, tool: 'gitleaks', category: 'secrets', secret_type: 'github-pat', title: `Jeton ${SECRET}`, message: `token=${SECRET}`, package: null }
    const r = renderTicket(f, { locale: 'fr', consoleUrl: CONSOLE })
    const d = { ...r, body: plain(r.body) }
    expect(d.body).not.toContain(SECRET)
    expect(d.title).not.toContain(SECRET)
    expect(d.body).toContain('github-pat')
    for (const c of [ticketComments.similar('fr', f, CONSOLE)]) expect(c).not.toContain(SECRET)
  })

  it('texte hostile d\'un outil neutralisé après passage dans le client', () => {
    const f = { ...base, message: '@admin #1 [clic](https://evil.exemple.test) <img src=x> ```\nfin' }
    const md = sanitizeForForge(renderTicket(f, { locale: 'fr', consoleUrl: CONSOLE }).body, { consoleUrl: CONSOLE })
    expect(md).not.toContain('<img')
    expect(md).not.toContain('](https://evil')
    expect(md).not.toMatch(/(^|[^⁠])@admin/)
  })
})

describe('rédaction IA (I26)', () => {
  it('marquée « proposé par IA » avec modèle et empreinte', () => {
    const ai = { title: 'Mettre lodash à jour', context: 'Contexte', risk: 'Risque', fix: 'Correction', model: 'qwen3:14b', digest: 'sha256:0123456789abcdef0123456789' }
    const r = renderTicket(base, { locale: 'fr', consoleUrl: CONSOLE, ai })
    const d = { ...r, body: plain(r.body) }
    expect(d.aiDrafted).toBe(true)
    expect(d.title).toContain('Mettre lodash à jour')
    expect(d.body).toMatch(/IA/)
    expect(d.body).toContain('qwen3:14b')
    expect(d.body).toContain('sha256:0123456789a')
    expect(d.body).toContain(findingMarker(base.fingerprint))
  })
})

describe('commentaires', () => {
  it('ne disent jamais que l\'appliance ferme le ticket', () => {
    expect(ticketComments.fixed('fr', base.id, 4)).toContain('11111111')
    expect(ticketComments.stillPresent('en', 5, [base.id])).toContain('#5')
    expect(ticketComments.verifyFailed('fr', 6)).toContain('6')
  })
})

describe('balisage Jira', () => {
  it('liens limités à la console et aux références connues', () => {
    const out = jiraFromMarkdown(`[ok](${CONSOLE}/findings) [cwe](https://cwe.mitre.org/data/definitions/79.html) [mal](https://evil.exemple.test/x)`, { consoleUrl: CONSOLE })
    expect(out).toContain(`[ok|${CONSOLE}/findings]`)
    expect(out).toContain('[cwe|https://cwe.mitre.org/data/definitions/79.html]')
    expect(out).not.toContain('https://evil.exemple.test')
    expect(out).toMatch(/hxxps|\[\.\]/)
  })

  it('macros, mentions et images neutralisées', () => {
    const out = jiraFromMarkdown('{color:red}x{color} !https://evil.exemple.test/i.png! [~admin] {{code}} | a', {})
    expect(out).not.toMatch(/(^|[^\\])\{color/)
    expect(out).not.toMatch(/(^|[^\\])!https/)
    expect(out).not.toMatch(/(^|[^\\])\[~admin/)
    expect(out).not.toMatch(/(^|[^\\])\|/)
  })

  it('blocs de code fermés, même tronqués', () => {
    const out = jiraFromMarkdown(`\`\`\`\n{noformat}\n${'x'.repeat(MAX_JIRA_TEXT)}\n\`\`\``, { maxLength: 500 })
    expect(out.length).toBeLessThanOrEqual(600)
    const opens = out.match(/\{noformat\}/g) ?? []
    expect(opens.length % 2).toBe(0)
  })

  it('gras, code et titres convertis', () => {
    const out = jiraFromMarkdown('### Titre\n\n**gras** et `code` et - puce', {})
    // Niveau décalé d'un cran : « h1 » reste réservé au titre du ticket.
    expect(out).toContain('h4. Titre')
    expect(out).toContain('*gras*')
    expect(out).toContain('{{code}}')
  })
})
