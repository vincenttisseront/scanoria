// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 (0.9, C) : contrôles déterministes de la tâche propose-fix, extrait
// joint, éditions transformées en lignes, description de la PR, commentaire I13.

import { describe, expect, it } from 'vitest'
import { boundFixContext, editsAcceptable, excerptSha256, ProposeFixOutput, proposeFix, type ProposeFixInput } from '../../server/ai/tasks/propose-fix'
import { editsToLines, excerptWindow, languageOf } from '../../server/remediation/fix'
import { fixPrBody } from '../../server/remediation/pr'
import { assessmentComment } from '../../server/remediation/tick'
import { sanitizeForForge } from '../../server/forges/sanitize'

const input: ProposeFixInput = {
  finding: { tool: 'bandit', rule_id: 'B602', category: 'sast', severity: 'high', title: 't', message: null, path: 'a.py', start_line: 3, end_line: 3, cwe: [] },
  file: { path: 'a.py', language: 'python', first_line: 2, lines: ['import os', 'os.system(cmd)', 'TOKEN = "***"'] },
}
const out = (edits: { start_line: number, end_line: number, replacement: string }[]) => ({ summary: 's', confidence: 'high' as const, edits })

describe('editsAcceptable', () => {
  it('accepte un remplacement dans l\'extrait', () => {
    expect(editsAcceptable(out([{ start_line: 3, end_line: 3, replacement: 'subprocess.run([cmd])' }]), input)).toBe(true)
  })
  it.each([
    ['exception en ligne', [{ start_line: 3, end_line: 3, replacement: 'os.system(cmd)  # nosec' }]],
    ['nosemgrep', [{ start_line: 3, end_line: 3, replacement: 'os.system(cmd)  # nosemgrep' }]],
    ['hors extrait', [{ start_line: 9, end_line: 9, replacement: 'x' }]],
    ['chevauchement', [{ start_line: 2, end_line: 3, replacement: 'x' }, { start_line: 3, end_line: 3, replacement: 'y' }]],
    ['ligne masquée réécrite', [{ start_line: 4, end_line: 4, replacement: 'TOKEN = env()' }]],
    ['caractère de sens d\'écriture', [{ start_line: 3, end_line: 3, replacement: 'x = 1 \u202E' }]],
    ['remplacement identique', [{ start_line: 3, end_line: 3, replacement: 'os.system(cmd)' }]],
  ])('refuse : %s', (_n, edits) => {
    expect(editsAcceptable(out(edits), input)).toBe(false)
  })
  it('sortie hors schéma rejetée par zod', () => {
    expect(ProposeFixOutput.safeParse({ summary: 's', confidence: 'sure', edits: [] }).success).toBe(false)
    expect(ProposeFixOutput.safeParse({ summary: 's', confidence: 'low', edits: [{ start_line: 1, end_line: 1, replacement: 'x', extra: 1 }] }).success).toBe(false)
  })
  it('accept de la tâche branché sur editsAcceptable', () => {
    expect(proposeFix.accept!(out([{ start_line: 3, end_line: 3, replacement: 'os.system(cmd) # noqa' }]), input)).toBe(false)
  })
})

describe('contexte joint', () => {
  const base = { path: 'a.py', first_line: 1, lines: ['password = "Sup3rS3cr3tValue-123456"', 'x = 1'], excerpt_sha256: 'a'.repeat(64), language: 'python', scan_id: '00000000-0000-4000-8000-000000000000' }
  it('masque les secrets avant envoi, refuse un contexte non conforme', () => {
    const c = boundFixContext(base)!
    expect(c.lines.join('\n')).not.toContain('Sup3rS3cr3tValue-123456')
    expect(boundFixContext({ ...base, extra: 1 })).toBeNull()
    expect(boundFixContext({ ...base, scan_id: 'x' })).toBeNull()
  })
  it('fenêtre bornée autour du résultat', () => {
    const lines = Array.from({ length: 500 }, (_, i) => `l${i + 1}`)
    const w = excerptWindow(lines, 250, 250)!
    expect(w.first).toBe(210)
    expect(w.lines).toHaveLength(81)
    expect(excerptWindow(lines, 600, 600)).toBeNull()
    expect(excerptSha256(['a', 'b'])).toMatch(/^[0-9a-f]{64}$/)
    expect(languageOf('infra/Dockerfile')).toBe('dockerfile')
  })
  it('fins de ligne CRLF conservées', () => {
    expect(editsToLines(out([{ start_line: 1, end_line: 1, replacement: 'a\nb\n' }]), true)[0]!.lines).toEqual(['a\r', 'b\r'])
  })
})

describe('textes publiés', () => {
  it('description de PR : mention IA, modèle, diff en bloc de code, mentions neutralisées', () => {
    const body = sanitizeForForge(fixPrBody({
      rule_id: 'B602', title: 'appel @admin #12', severity: 'high', path: 'a.py', start_line: 3, tool: 'bandit', model: 'm', model_digest: 'sha256:1',
      summary: 'voir https://exemple.test/x', confidence: 'high', diff: '--- a/a.py\n+++ b/a.py\n', verifyScanId: null, commit: 'c'.repeat(40), locale: 'fr', link: null,
    }))
    expect(body).toContain('Proposé par IA')
    expect(body).toContain('```diff')
    expect(body).not.toMatch(/(^|\s)@admin/)
    expect(body).not.toContain('https://exemple.test/x')
  })
  it('commentaire I13 : marqué IA, modèle, jamais d\'approbation', () => {
    const md = assessmentComment({ summary: 'Montée corrective.', breaking_risk: 'low', risks: [], checks: ['tests'] }, { name: 'm', digest: 'sha256:2' }, 'en')
    expect(md).toContain('proposed by AI')
    expect(md).toContain('never merges')
    expect(md).toContain('Breaking risk')
  })
})
