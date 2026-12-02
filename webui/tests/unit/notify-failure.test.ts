// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Notification d'une analyse en échec : cause déduite sans IA (G12),
// libellé traduit, diagnostic IA (I15) joint et marqué.

import { describe, expect, it } from 'vitest'
import { failureCause, moduleCause } from '../../server/notify/scan'
import { AI_NOTE_TASK, aiLabel, renderBlocks, renderEmail, webhookPayload, type NotifyData } from '../../server/notify/render'
import { DEFAULT_ADMIN_EVENTS, DEFAULT_GENERATIONS } from '../../server/notify/channels'

const CONSOLE = 'https://analyse.exemple.test'
const SCAN = '00000000-0000-4000-8000-000000000002'

describe('cause d\'un échec d\'analyse', () => {
  it('état du module, puis classe d\'erreur', () => {
    expect(moduleCause({ status: 'oom', error_class: 'infra' })).toBe('memory')
    expect(moduleCause({ status: 'timeout', error_class: null })).toBe('timeout')
    expect(moduleCause({ status: 'missing', error_class: 'infra' })).toBe('image')
    expect(moduleCause({ status: 'invalid-output', error_class: 'tool' })).toBe('invalid-output')
    expect(moduleCause({ status: 'error', error_class: 'infra' })).toBe('infrastructure')
    expect(moduleCause({ status: 'error', error_class: 'input' })).toBe('invalid-input')
    expect(moduleCause({ status: 'error', error_class: 'tool' })).toBe('tool-error')
    expect(moduleCause({ status: 'error', error_class: null })).toBe('unknown')
  })

  it('analyse : la cause la plus utile à l\'exploitant l\'emporte', () => {
    expect(failureCause([{ status: 'error', error_class: 'tool' }, { status: 'oom', error_class: 'infra' }], null)).toBe('memory')
    expect(failureCause([{ status: 'error', error_class: 'tool' }, { status: 'missing', error_class: 'infra' }], null)).toBe('image')
    expect(failureCause([], { code: 'E_RUNNER', class: 'infra' })).toBe('infrastructure')
    expect(failureCause([], { code: 'timeout' })).toBe('timeout')
    expect(failureCause([], null)).toBe('unknown')
  })
})

describe('rendu d\'une analyse en échec', () => {
  const data: NotifyData = {
    project: { id: '00000000-0000-4000-8000-000000000001', slug: 'portail', name: 'Portail' },
    scan: { id: SCAN, number: 12, ref: 'main', status: 'done', verdict: 'inconclusive' },
    facts: { cause: 'memory', failed_modules: 1, error: null, error_class: null },
    items: [{ kind: 'module', label: 'trivy', detail: 'oom · infra' }],
    link: `/scans/${SCAN}`,
  }
  const ai = { [SCAN]: { text: 'Trivy a manqué de mémoire. Relancez après avoir libéré de la RAM.', model: 'modele:7b', digest: 'sha256:abcdef0123456789' } }

  it('cause en clair, en français et en anglais', () => {
    const fr = renderEmail('scan.failed', [data], { locale: 'fr', consoleUrl: CONSOLE })
    expect(fr.text).toContain('Cause : mémoire insuffisante')
    expect(fr.text).toContain('- trivy · oom · infra')
    expect(fr.text).toContain('Modules en échec : 1')
    const en = renderEmail('scan.failed', [data], { locale: 'en', consoleUrl: CONSOLE })
    expect(en.text).toContain('Cause: out of memory')
    // Code de cause inconnu : affiché tel quel (nettoyé), jamais traduit au hasard.
    const odd = renderEmail('scan.failed', [{ ...data, facts: { cause: 'autre' } }], { locale: 'fr', consoleUrl: CONSOLE })
    expect(odd.text).toContain('Cause : autre')
  })

  it('diagnostic IA (I15) joint, marqué « proposé par IA », distinct du résumé', () => {
    expect(AI_NOTE_TASK['scan.failed']).toBe('diagnose-scan')
    expect(AI_NOTE_TASK['scan.summary']).toBe('summarize-scan')
    const m = renderEmail('scan.failed', [data], { locale: 'fr', consoleUrl: CONSOLE, ai })
    expect(m.text).toContain('Diagnostic proposé par IA · modele:7b')
    expect(m.text).toContain('Trivy a manqué de mémoire.')
    expect(renderBlocks('scan.failed', [data], { locale: 'en', consoleUrl: CONSOLE, ai }).aiLabel).toBe('Diagnosis proposed by AI')
    expect(aiLabel('gate.blocked', 'fr')).toBe('Résumé proposé par IA')
    const p = webhookPayload('scan.failed', [data], { locale: 'fr', consoleUrl: CONSOLE, ai, deliveryId: 'd', timestamp: 1_800_000_000 })
    const item = (p.items as Record<string, unknown>[])[0]!
    expect(item.ai_diagnosis).toMatchObject({ proposed_by_ai: true, model: 'modele:7b' })
    expect(item.ai_summary).toBeUndefined()
    expect(item.facts).toMatchObject({ cause: 'memory', failed_modules: 1 })
  })
})

describe('abonnements par défaut des administrateurs', () => {
  it('l\'analyse en échec est une génération à part (atteint aussi les administrateurs déjà abonnés)', () => {
    expect(DEFAULT_GENERATIONS[0]!.events).not.toContain('scan.failed')
    expect(DEFAULT_GENERATIONS.find(g => g.events.includes('scan.failed'))!.setting).not.toBe(DEFAULT_GENERATIONS[0]!.setting)
    expect(DEFAULT_ADMIN_EVENTS).toContain('scan.failed')
    expect(new Set(DEFAULT_GENERATIONS.map(g => g.setting)).size).toBe(DEFAULT_GENERATIONS.length)
  })
})
