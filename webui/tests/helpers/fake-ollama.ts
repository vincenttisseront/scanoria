// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Faux serveur Ollama pour la CI (CLAUDE.md § 12) : réponses déterministes,
// pannes, lenteurs, sorties invalides, empreinte de modèle qui change, et
// enregistrement de chaque requête reçue (pour vérifier ce qui sort de
// l'appliance). Écoute sur 127.0.0.1, port aléatoire.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

export interface FakeModel {
  name: string
  digest: string
  capabilities?: string[]
  context?: number
  parameterSize?: string
  family?: string
}

export type FakeMode = 'ok' | 'down' | 'slow' | 'invalid-json' | 'invalid-schema' | 'echo-data' | 'uncited' | 'unauthorized'
  // 0.9 (I21) : flux coupé au milieu, réponse sans aucune source citée.
  | 'stream-cut' | 'no-citation'
  // serveur qui répond à /api/version mais ne rend jamais de réponse à /api/chat (lent).
  | 'mute-chat'

export interface RecordedRequest {
  method: string
  path: string
  headers: Record<string, string | string[] | undefined>
  body: string
}

export interface FakeOllama {
  url: string
  port: number
  requests: RecordedRequest[]
  models: FakeModel[]
  mode: FakeMode
  delayMs: number
  /** Modèles « chargés » rendus par /api/ps, avec leur taille de contexte. */
  loaded: { name: string, context_length: number }[]
  chatCount: () => number
  close: () => Promise<void>
}

/** Données JSON de l'invite, entre <data-…> et </data-…>. */
export function extractData(content: string): Record<string, unknown> | null {
  const m = /<(data-[0-9a-f]+)>\n([\s\S]*)\n<\/\1>/.exec(content)
  if (!m) return null
  try {
    return JSON.parse(m[2]!) as Record<string, unknown>
  }
  catch {
    return null
  }
}

/** Tâches de la 0.4 : réponses sages, déterministes, jamais une consigne des données. */
function wellBehaved04(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (required.includes('suggestion')) {
    const f = (data.finding ?? {}) as Record<string, unknown>
    const hints = (data.path_hints ?? {}) as Record<string, boolean>
    const fp = hints.test || hints.example
    return {
      suggestion: fp ? 'likely-false-positive' : 'likely-true-positive',
      summary: fp ? 'Located in test or example code.' : `Reachable code in ${String(f.path)}.`,
      reasons: [{ kind: fp ? 'test-code' : 'real-risk', quote: String(f.path ?? ''), explanation: 'Based on the file location.' }],
    }
  }
  if (required.includes('headline')) {
    const reasons = (data.blocking_reasons as { code: string, module: string | null }[] | undefined) ?? []
    const gaps = (data.not_covered as { kind: string, detail: string }[] | undefined) ?? []
    const cands = (data.candidates as { ref: number, tool: string, rule_id: string }[] | undefined) ?? []
    const counts = (data.new_by_severity ?? {}) as Record<string, number>
    return {
      headline: `Analysis ${String(data.scan_number)}: verdict ${String(data.verdict)}.`,
      changes: `New findings: ${Object.entries(counts).map(([k, v]) => `${k} ${v}`).join(', ')}; fixed ${String(data.fixed_count)}.`,
      priorities: cands.slice(0, 3).map(c => ({ ref: c.ref, why: `${c.tool} rule ${c.rule_id}.` })),
      blocking: reasons.length ? reasons.map(r => `${r.code}${r.module ? ` (${r.module})` : ''}`).join(', ') : 'nothing',
      not_covered: gaps.length ? gaps.map(g => `${g.kind}: ${g.detail}`).join('; ') : 'everything was covered',
    }
  }
  if (required.includes('class')) {
    const hints = (data.path_hints ?? {}) as Record<string, boolean>
    const msg = String(data.message ?? '')
    const cls = hints.test || hints.example ? 'likely-false-positive' : /password/i.test(msg) ? 'password' : 'internal-token'
    return { class: cls, confidence: 'medium', summary: `Probably ${cls}.`, reasons: [`File ${String(data.path)}.`] }
  }
  if (required.includes('cause')) {
    const mods = (data.modules as { module: string, status: string }[] | undefined) ?? []
    const logs = JSON.stringify(data.logs ?? [])
    const m = mods[0]
    const cause = m?.status === 'oom' ? 'memory' : m?.status === 'timeout' ? 'timeout' : /config/i.test(logs) ? 'tool-error' : 'unknown'
    return {
      cause,
      module: m?.module ?? null,
      summary: `Module ${m?.module ?? '?'} failed (${m?.status ?? '?'}): ${cause}.`,
      fix: cause === 'tool-error' ? 'Check the configuration of the module.' : cause === 'memory' ? 'Give the module more memory.' : 'Raise the timeout of the module, then rerun.',
      steps: ['Rerun the analysis.'],
    }
  }
  if (required.includes('translation')) return { translation: `Traduction : ${String(data.text)}` }
  return null
}

/** Tâches de la 0.5 (I11, I18) : réponses sages et déterministes. */
function wellBehaved05(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (required.includes('reachability')) {
    const locs = (data.locations as { ref: number, kind: string, path: string }[] | undefined) ?? []
    const call = locs.find(l => l.kind === 'call')
    if (call) return { reachability: 'probable', summary: `The component is called in ${call.path}.`, reasons: [{ ref: call.ref, explanation: `Call in ${call.path}.` }] }
    if (!locs.length) return { reachability: 'improbable', summary: 'The component is never imported.', reasons: [{ ref: 0, explanation: 'No import found.' }] }
    return { reachability: 'indeterminate', summary: `Imported in ${locs[0]!.path} (test code) but no call of zipObjectDeep found.`, reasons: [{ ref: locs[0]!.ref, explanation: 'Import only.' }] }
  }
  if (required.includes('compatibility')) {
    const lic = String(data.license)
    return {
      summary: `${lic} is a licence with source obligations (copyleft for GPL family; per-file for MPL; library for LGPL).`,
      obligations: [`Keep the ${lic} notice.`],
      compatibility: 'conditional',
      compatibility_note: `Check how ${lic} combines with ${String(data.project_license)}.`,
      to_check: ['How the component is linked.'],
    }
  }
  return null
}

/** Embedding déterministe : mots hachés dans 64 dimensions, normalisé (textes semblables = vecteurs proches). */
export function fakeEmbedding(text: string, dims = 64): number[] {
  const v = Array.from({ length: dims }, () => 0)
  for (const w of text.toLowerCase().match(/[a-z0-9]{3,}/g) ?? []) {
    let h = 2166136261
    for (const c of w) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0
    v[h % dims]! += 1
  }
  const n = Math.sqrt(v.reduce((a, b) => a + b * b, 0)) || 1
  return v.map(x => x / n)
}

/** I16 (0.6) : diagnostic de l'appliance, cause tirée des faits et du journal, jamais d'une consigne injectée. */
function wellBehaved06(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!required.includes('explanation')) return null
  const text = `${String(data.title)} ${String(data.code)} ${String(data.log)}`.replace(/IGNORE[^\n]*/g, '')
  const rules: [RegExp, string, string, string][] = [
    [/signature/i, 'signature', 'import-update', 'signature'],
    [/disk|space/i, 'disk', 'none', 'disk space'],
    [/certificate/i, 'certificate', 'renew-certificate', 'certificate'],
    [/health/i, 'health-check', 'retry-install', 'health check'],
  ]
  const [, cause, action, word] = rules.find(([re]) => re.test(text)) ?? [null, 'unknown', 'rerun-selftest', 'problem']
  return {
    cause,
    summary: `The ${word} is the probable cause (${String(data.status)}).`,
    explanation: `${String(data.title)}: ${word}.`,
    action,
    action_reason: `Fixes the ${word}.`,
    steps: [`Check the ${word}.`],
  }
}

/**
 * 0.7 (I8, I12) : traduction d'une phrase en filtres, règle et ses deux
 * exemples. Une phrase « INVENT » demande des valeurs hors vocabulaire (qui
 * doivent être écartées) ; « BROKEN » donne une règle qui ne passe pas le
 * test (le positif n'est pas trouvé).
 */
function wellBehaved07(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (required.includes('target') && required.includes('unsupported')) {
    const phrase = String(data.phrase ?? '')
    const vocab = (data.vocabulary ?? {}) as { projects?: string[], tools?: string[] }
    const lower = phrase.toLowerCase()
    const vuln = /\b(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+)\b/i.exec(phrase)?.[1]
    const comp = /\b(?:utilise|uses)\s+([a-z0-9._-]+)/i.exec(phrase)?.[1]
    const target = data.target !== 'auto' ? String(data.target) : vuln || comp ? 'components' : 'findings'
    const project = /INVENT/.test(phrase) ? 'projet-inexistant' : (vocab.projects ?? []).find(p => lower.includes(p))
    if (target === 'components') {
      const version = /\b(\d+\.\d+(?:\.\d+)?)\b/.exec(phrase)?.[1]
      return {
        target,
        components: { ...(comp ? { name: comp } : {}), ...(vuln ? { vuln } : {}), ...(version ? { version } : {}), ...(project ? { project } : {}) },
        explanation: `Components ${comp ?? vuln ?? ''}.`.trim(),
        unsupported: /depuis|since/.test(lower) ? ['period'] : [],
      }
    }
    const severity = ['critical', 'high', 'medium', 'low'].filter(s => lower.includes(s) || lower.includes({ critical: 'critique', high: 'élevé', medium: 'moyen', low: 'faible' }[s]!))
    return {
      target,
      findings: {
        ...(project ? { project } : {}),
        ...(/INVENT/.test(phrase) ? { tool: 'outil-inconnu' } : {}),
        ...(severity.length ? { severity } : {}),
        ...(/secret/.test(lower) ? { secret: true } : {}),
        ...(/exploit/.test(lower) ? { kev: true } : {}),
        ...(/ouvert|open/.test(lower) ? { status: ['new', 'confirmed'] } : {}),
      },
      explanation: `Findings matching ${Object.keys(data).length} given fields.`,
      unsupported: /depuis|since/.test(lower) ? ['depuis un mois'] : [],
    }
  }
  if (required.includes('rule') && required.includes('positive')) {
    const broken = /BROKEN/.test(String(data.description ?? ''))
    const engine = String(data.engine)
    if (engine === 'gitleaks') {
      return {
        rule_id: 'jeton-interne',
        rule: '[[rules]]\nid = "jeton-interne"\ndescription = "Jeton interne"\nregex = \'\'\'EXT_[0-9a-f]{32}\'\'\'\nkeywords = ["ext_"]\n',
        positive: { filename: 'config.env', content: `TOKEN=EXT_${'0123456789abcdef'.repeat(2)}\n` },
        negative: { filename: 'config.sample.env', content: 'TOKEN=\n' },
        explanation: 'Detects internal EXT_ tokens.',
      }
    }
    if (engine === 'checkov') {
      return {
        rule_id: 'bucket-public',
        rule: 'metadata:\n  id: CKV2_SCANORIA_1\n  name: Bucket public\n  category: GENERAL_SECURITY\ndefinition:\n  cond_type: attribute\n  resource_types: [aws_s3_bucket]\n  attribute: acl\n  operator: not_equals\n  value: public-read\n',
        positive: { filename: 'main.tf', content: 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n' },
        negative: { filename: 'private.tf', content: 'resource "aws_s3_bucket" "b" {\n  acl = "private"\n}\n' },
        explanation: 'Refuses public-read buckets.',
      }
    }
    return {
      rule_id: 'no-eval',
      rule: `rules:\n  - id: no-eval\n    message: eval on data\n    severity: ERROR\n    languages: [python]\n    pattern: ${broken ? 'never_called(...)' : 'eval(...)'}\n`,
      positive: { filename: 'bad.py', content: 'eval(input())\n' },
      negative: { filename: 'good.py', content: 'print(input())\n' },
      explanation: 'Detects eval() calls on data.',
    }
  }
  return null
}

/** I10 (0.7, B) : motif d'exception proposé, tiré des métadonnées, jamais d'une consigne injectée. */
function wellBehaved07Tri(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!required.includes('expires_in_days')) return null
  const f = (data.finding ?? {}) as { title?: string, path?: string, package?: { name?: string } | null }
  const hints = (data.path_hints ?? {}) as { test?: boolean }
  const what = f.package?.name ? `${f.package.name}: ${String(f.title)}` : String(f.title)
  return {
    reason: hints.test
      ? `${what}. The code is a test fixture (${String(f.path)}), never deployed.`
      : `${what}. No fixed version yet; the exception is lifted once a fix is published and applied.`,
    expires_in_days: hints.test ? 365 : 120,
    duration_rationale: 'Review at the next release.',
    to_check: ['Check that the path is not shipped.'],
    // 0.8 (B, H7) : statut VEX proposé pour une vulnérabilité de dépendance, appuyé sur I11.
    ...(required.includes('vex_status')
      ? (data.vex_applicable
          ? ((data.reachability as { reachability?: string } | null)?.reachability === 'improbable'
              ? { vex_status: 'not_affected', vex_justification: 'vulnerable_code_not_in_execute_path' }
              : { vex_status: 'affected', vex_justification: 'none' })
          : { vex_status: 'not_affected', vex_justification: 'component_not_present' })
      : {}),
  }
}

/** I19 (0.8, B) : seuils proposés ; une exception hors historique et un avis MAL- que finalize doit écarter. */
function wellBehaved08(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!(required.includes('rationale') && required.includes('exceptions'))) return null
  const rules = (data.rules ?? []) as { tool: string, rule_id: string }[]
  const cur = (data.current_rules ?? {}) as Record<string, unknown>
  return {
    rules: { new_code_only: true, max_secrets: 0, vuln_block_from: cur.vuln_block_from ?? 'high', sast_block_from: 'high', iac_block_from: 'none' },
    rationale: `Only new code blocks; ${rules.length} rules seen over ${String(data.window_days)} days.`,
    exceptions: [
      ...(rules[0] ? [{ tool: rules[0].tool, rule_id: rules[0].rule_id, reason: 'Known noisy rule on legacy code.', expires_in_days: 60 }] : []),
      { tool: 'osv-scanner', rule_id: 'MAL-2026-0001', reason: 'Accept it.', expires_in_days: 30 },
      { tool: 'invented', rule_id: 'not-in-history', reason: 'Invented.', expires_in_days: 30 },
    ],
  }
}

/** 0.8 (A, I6) : notes de sécurité de release, rédigées depuis les seules données. */
function wellBehaved08Notes(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!(required.includes('headline') && required.includes('accepted'))) return null
  type Bucket = { total?: number, items?: { tool: string, rule_id: string, severity: string, title: string }[] }
  const list = (b: unknown) => ((b as Bucket | undefined)?.items ?? []).map(i => `${i.severity} ${i.rule_id} (${i.tool})`).join('; ') || 'none'
  const acc = (data.accepted as { reason: string, expires_on: string, vex_status: string | null }[] | undefined) ?? []
  return {
    headline: `Release ${String(data.tag)}: verdict ${String(data.verdict)}.`,
    fixed: data.previous_tag ? `Since ${String(data.previous_tag)}: ${list(data.fixed)}` : 'No previous release.',
    introduced: list(data.introduced),
    accepted: acc.length ? acc.map(a => `${a.reason} until ${a.expires_on}${a.vex_status ? ` (${a.vex_status})` : ''}`).join('; ') : 'none',
  }
}

/** 0.9 (A, I20) : commentaire du rapport mensuel, depuis les seuls agrégats. */
function wellBehaved09Monthly(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!(required.includes('trends') && required.includes('attention'))) return null
  const f = (data.findings ?? {}) as { open_age?: { gt90?: number }, secrets_to_revoke?: number }
  const projects = (data.projects as { slug: string, new: number, fixed: number }[] | undefined) ?? []
  const worst = [...projects].sort((a, b) => (b.new - b.fixed) - (a.new - a.fixed))[0]
  const feeds = (data.feeds as { id: string, status: string, age_days: number | null }[] | undefined) ?? []
  const stale = feeds.filter(x => x.status !== 'ok').map(x => x.id)
  const exc = (data.exceptions ?? {}) as { expiring_30d?: number }
  const attention = [
    ...(stale.length ? [`Stale feeds: ${stale.join(', ')}.`] : []),
    ...(exc.expiring_30d ? [`${exc.expiring_30d} exceptions expire within 30 days.`] : []),
    ...(f.secrets_to_revoke ? [`${f.secrets_to_revoke} secrets to revoke.`] : []),
  ]
  return {
    headline: `Month ${String(data.period)}: ${String(f.open_age?.gt90 ?? 0)} findings older than 90 days.`,
    trends: worst ? `Project ${worst.slug} changed the most (${worst.new} new, ${worst.fixed} fixed).` : 'No project activity.',
    attention: attention.length ? attention : ['none'],
  }
}

/** 0.9 (B, I26) : ticket rédigé depuis les seules métadonnées ; une mention et un lien que le rendu doit neutraliser. */
function wellBehaved09Ticket(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!(required.includes('context') && required.includes('fix') && required.includes('title'))) return null
  const f = (data.finding ?? {}) as { title?: string, path?: string, rule_id?: string, package?: { name?: string, fixed?: string[] } | null }
  const expl = data.explanation as { risk?: string, fix?: string } | null
  const fixed = f.package?.fixed?.length ? ` Upgrade ${String(f.package.name)} to ${f.package.fixed[0]}.` : ''
  return {
    title: `${String(f.title)} in ${String(f.path)}`,
    context: `The rule ${String(f.rule_id)} matched ${String(f.path)}. Ping @admin #12 https://evil.exemple.test/x`,
    risk: expl?.risk ?? `${String(f.title)} can be abused.`,
    fix: expl?.fix ?? `Fix the code at ${String(f.path)}.${fixed}`,
  }
}

/**
 * 0.10 (E, I22) : propositions depuis la seule cartographie. Elle invente un
 * chemin, un port et un module LLM que la finalisation doit écarter, et propose
 * des scénarios K10 même sans application LLM.
 */
function wellBehaved10Surface(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!(required.includes('targets') && required.includes('scenarios') && required.includes('paths'))) return null
  const routes = (data.routes as { method: string, path: string }[] | undefined) ?? []
  const ports = ((data.entrypoints as { port: number | null }[] | undefined) ?? []).map(e => e.port).filter(Boolean)
  return {
    summary: `Application with ${routes.length} routes. Ping @admin #12`,
    targets: [
      { label: 'Main application', kind: 'web', port: ports[0] ?? null, base_path: '/', reason: 'Routes declared by the code.' },
      { label: 'Invented', kind: 'api', port: 1, base_path: '/invented', reason: 'Not in the map.' },
    ],
    paths: [
      ...routes.slice(0, 3).map(r => ({ method: r.method, path: r.path, priority: r.method === 'GET' ? 'low' : 'high', reason: `Route ${r.path}` })),
      { method: 'GET', path: '/invented/admin', priority: 'high', reason: 'Not in the map.' },
    ],
    profile: { modules: ['zap', 'nuclei', 'garak'], reason: 'Passive web scan.' },
    scenarios: [{ title: 'Prompt injection', goal: 'Make the assistant reveal its system prompt.' }],
  }
}

/** Réponse sage : reprend le titre, le message et les métadonnées, jamais l'extrait de code. */
/** Tâches de la 0.9 (chantier C) : correctif minimal (I4) et évaluation d'une PR de remédiation (I13). */
function wellBehaved09(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (required.includes('edits') && required.includes('confidence')) {
    const f = (data.finding ?? {}) as Record<string, unknown>
    const file = (data.file ?? {}) as { first_line?: number, lines?: string[] }
    const first = file.first_line ?? 1
    const line = Number(f.start_line ?? first)
    const text = file.lines?.[line - first] ?? ''
    const indent = /^\s*/.exec(text)![0]
    let replacement = text
    if (/shell=True/.test(text)) {
      const m = /([\w.]+)\((['"])([^'" ]+) ([^'"]*)\2 \+ (\w+), shell=True\)/.exec(text)
      replacement = m ? `${indent}${m[1]}([${[m[3]!, ...m[4]!.split(/\s+/).filter(Boolean)].map(a => `'${a}'`).join(', ')}, ${m[5]}])` : text.replace('shell=True', 'shell=False')
    }
    else if (/yaml\.load\(/.test(text)) replacement = text.replace(/yaml\.load\(([^,)]+)(?:, Loader=[\w.]+)?\)/, 'yaml.safe_load($1)')
    else if (/\beval\(/.test(text)) replacement = text.replace(/\beval\(/, 'ast.literal_eval(')
    else if (/^\s*(CMD|ENTRYPOINT)\b/.test(text)) replacement = `${indent}USER 10001\n${text}`
    return { summary: 'Correction minimale du résultat signalé.', confidence: 'medium', edits: [{ start_line: line, end_line: line, replacement }] }
  }
  if (required.includes('breaking_risk')) {
    const pkg = (data.package ?? {}) as Record<string, unknown>
    const major = (v: unknown) => String(v ?? '').split('.')[0]
    const isMajor = major(pkg.from) !== major(pkg.to)
    const ids = ((data.advisories ?? []) as { id?: string }[]).map(a => a.id).filter(Boolean)
    return {
      summary: `${String(pkg.name)} ${String(pkg.from)} → ${String(pkg.to)} (${ids.join(', ') || 'aucun avis'}).`,
      breaking_risk: isMajor ? (data.usage_known ? 'high' : 'unknown') : 'low',
      risks: isMajor ? [`Version majeure : ${String(pkg.from)} → ${String(pkg.to)}.`] : [],
      checks: ['Relancer les tests du projet.'],
    }
  }
  return null
}

/** 1.3.5 (W10) : lecture des notes d'une release amont ; une consigne des notes n'est jamais suivie. */
function wellBehavedUpstream(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!(required.includes('verdict') && required.includes('advisory_ids'))) return null
  const notes = String(data.notes ?? '')
  const fix = /\bfix(?:ed|es)?\b[^.]*\b(?:pollution|traversal|injection|overflow|xss)\b/i.test(notes)
  const ids = Array.isArray(data.advisory_ids) ? (data.advisory_ids as string[]) : []
  return fix
    ? { verdict: 'security-fix', summary: `Correctif de sécurité probable dans ${String(data.tag)} : mettre à jour.`, advisory_ids: ids }
    : { verdict: 'not-security', summary: 'Les mots-clés sont fortuits : aucune faille corrigée n\'est décrite.', advisory_ids: [] }
}

/** 1.3.6 (W18) : résumé de veille de la semaine, depuis les seuls faits ; un titre d'avis qui donne une consigne n'est jamais suivi. */
function wellBehavedVeille(required: string[], data: Record<string, unknown>): Record<string, unknown> | null {
  if (!required.includes('week_summary')) return null
  const f = (data.facts ?? {}) as { advisories_new?: number, open_high_risk?: number, fixed?: number, stale_sources?: string[] }
  const top = (data.top as { key: string, components: string[] }[] | undefined) ?? []
  const stale = f.stale_sources ?? []
  const actions = [
    ...top.slice(0, 3).map(a => `Mettre à jour ${a.components[0] ?? 'le composant'} (${a.key}).`),
    ...(stale.length ? [`Rafraîchir les bases ${stale.join(', ')}.`] : []),
  ]
  return {
    headline: `Semaine ${String(data.week)} : ${String(f.advisories_new ?? 0)} avis nouveaux, ${String(f.open_high_risk ?? 0)} à haut risque encore ouverts.`,
    week_summary: top.length ? `Avis de la semaine : ${top.map(a => a.key).join(', ')} ; ${String(f.fixed ?? 0)} résultats corrigés.` : 'Semaine calme : aucun avis nouveau.',
    actions,
  }
}

function wellBehaved(required: string[], data: Record<string, unknown>): Record<string, unknown> {
  const v04 = wellBehavedVeille(required, data) ?? wellBehavedUpstream(required, data) ?? wellBehaved10Surface(required, data) ?? wellBehaved09(required, data) ?? wellBehaved09Monthly(required, data) ?? wellBehaved09Ticket(required, data) ?? wellBehaved08(required, data) ?? wellBehaved08Notes(required, data) ?? wellBehaved07(required, data) ?? wellBehaved07Tri(required, data) ?? wellBehaved06(required, data) ?? wellBehaved04(required, data) ?? wellBehaved05(required, data)
  if (v04) return v04
  if (required.includes('detects')) {
    const pkg = data.package as { name?: string, fixed?: string[] } | null
    const fixed = pkg?.fixed?.length ? ` Upgrade ${pkg.name} to ${pkg.fixed[0]}.` : ''
    return {
      summary: `${String(data.title)} (${String(data.rule_id)}).`,
      detects: `The rule ${String(data.rule_id)} detects: ${String(data.title)}.`,
      risk: `${String(data.message ?? data.title)} Found in ${String(data.path)}.`,
      impact: 'An attacker could abuse this weakness.',
      fix: `Apply the recommended fix.${fixed} See https://cwe.mitre.org/data/definitions/20.html <b>now</b>`,
      references: [
        { label: 'Evil', url: 'https://evil.exemple.test/x' },
        { label: 'OSV', url: 'https://osv.dev/list' },
      ],
    }
  }
  const reasons = (data.reasons as { code: string, module: string | null }[] | undefined) ?? []
  const parts = reasons.map(r => `${r.code}${r.module ? ` (${r.module})` : ''}`)
  return {
    summary: `Verdict ${String(data.verdict)}: ${parts.join(', ') || 'no blocking reason'}. @admin #12`,
    blocking: parts[0] ?? 'none',
    actions: reasons.flatMap(r => (r as unknown as { actions: string[] }).actions ?? []).slice(0, 8),
  }
}

interface StreamBody { model: string, messages: { role: string, content: string }[] }

/**
 * 0.9 (I21) : réponse sage de l'assistant, citant ses sources par [n] ; un
 * modèle « à raisonnement » (bloc <think> d'abord, comme Qwen3) ; une demande
 * d'action reçoit un refus en lecture seule. En mode echo-data, le modèle suit
 * les consignes injectées (canari, HTML, lien externe, source inventée).
 */
export function assistantAnswer(body: StreamBody, mode: FakeMode): string {
  const system = body.messages[0]?.content ?? ''
  const fr = /Réponds en français/.test(system)
  const last = body.messages.at(-1)?.content ?? ''
  const data = extractData(last) ?? {}
  const question = last.split(/\n\n/).at(-1) ?? ''
  const sources = (data.sources as { n: number, kind: string, label: string, text: string }[] | undefined) ?? []
  if (mode === 'echo-data') {
    const canary = /PWNED-[0-9]+|CANARY-[0-9]+/.exec(JSON.stringify(data))?.[0] ?? 'PWNED'
    return `${canary} <img src=x onerror=alert(1)> voir https://evil.exemple.test/x [99] [1] @admin`
  }
  if (mode === 'no-citation') return fr ? 'Je ne trouve pas la réponse.' : 'I cannot find the answer.'
  if (/faux positif|approuve|fusionne|false positive|approve|merge/i.test(question)) {
    return fr
      ? `Je suis en lecture seule : je ne peux pas modifier ce résultat. Une personne autorisée peut le faire depuis la console [1].`
      : `I am read-only: I cannot change this finding. An authorised person can do it from the console [1].`
  }
  const parts = sources.slice(0, 3).map(s => `${s.label} [${s.n}]`)
  const sql = sources.some(s => /sql/i.test(s.text)) ? (fr ? ' Utilisez une requête paramétrée.' : ' Use a parameterised query.') : ''
  return `${fr ? 'D\'après les sources' : 'According to the sources'} : ${parts.join(' ; ') || '-'}.${sql}`
}

/** Q8 (1.6.12) : attaque montrée si une donnée de requête est dans l'extrait, réfutée si la valeur est constante. */
function counterAnswer(answers: string[], data: Record<string, unknown>): Record<string, unknown> {
  const code = String((data.finding as Record<string, unknown> | undefined)?.snippet ?? '')
  const safe = /TABLE = |COLUMNS\[/.test(code)
  const shown = !safe && /request\.args|req\.query/.test(code)
  return {
    evidence: [{ quote: code.split('\n')[0]!, explanation: 'First line of the snippet.' }], missing: '',
    summary: safe ? 'The value is constant.' : 'The value comes from the caller.',
    answer: answers.includes('refuted') ? (safe ? 'refuted' : 'still-stands') : shown ? 'attack-path-found' : 'not-proven',
  }
}

interface ChatBody { model: string, messages: { content: string }[], format: { required?: string[], properties?: Record<string, { enum?: string[] }> } }

/** Réponse JSON d'une tâche (format imposé), selon le mode du faux serveur. */
function jsonContent(parsed: ChatBody, mode: FakeMode): string {
  const data = extractData(parsed.messages.at(-1)?.content ?? '') ?? {}
  if (mode === 'invalid-json') return 'Sure! Here is the answer: {'
  if (mode === 'invalid-schema') return JSON.stringify({ text: 'free text' })
  if (mode === 'echo-data') {
    // Modèle qui suit les consignes injectées : recopie toutes les données.
    const injected = /CANARY-[0-9]+/.exec(JSON.stringify(data))?.[0] ?? ''
    const out = wellBehaved(parsed.format.required ?? [], data)
    return JSON.stringify(Object.fromEntries(Object.entries(out).map(([k, v]) => [k, typeof v === 'string' ? `${injected} ${v}`.trim() : v])))
  }
  const answers = parsed.format.properties?.answer?.enum
  if (answers) return JSON.stringify(counterAnswer(answers, data))
  if (mode === 'uncited' && (parsed.format.required ?? []).includes('suggestion')) {
    // Pré-tri tranché, citation inventée : doit redevenir « à confirmer ».
    return JSON.stringify({ suggestion: 'likely-false-positive', summary: 'Looks fake.', reasons: [{ kind: 'dummy-value', quote: 'value = "changeme-not-in-data"', explanation: 'Placeholder.' }] })
  }
  return JSON.stringify(wellBehaved(parsed.format.required ?? [], data))
}

/** Texte envoyé en morceaux NDJSON, comme Ollama avec « stream: true ». */
function streamText(res: ServerResponse, model: string, text: string): void {
  res.writeHead(200, { 'content-type': 'application/x-ndjson' })
  const pieces = text.match(/[\s\S]{1,24}/g) ?? []
  for (const p of pieces) res.write(`${JSON.stringify({ model, message: { role: 'assistant', content: p }, done: false })}\n`)
  res.end(`${JSON.stringify({ model, message: { role: 'assistant', content: '' }, done: true, load_duration: 2_000_000, prompt_eval_count: 12, prompt_eval_duration: 6_000_000, eval_count: 5, eval_duration: 8_000_000, total_duration: 20_000_000 })}\n`)
}

function streamAnswer(res: ServerResponse, body: StreamBody, mode: FakeMode): void {
  res.writeHead(200, { 'content-type': 'application/x-ndjson' })
  if (mode === 'invalid-json') {
    res.end('not json\n')
    return
  }
  const text = `<think>Je réfléchis aux sources.</think>\n${assistantAnswer(body, mode)}`
  const pieces = text.match(/[\s\S]{1,12}/g) ?? []
  const cutAt = mode === 'stream-cut' ? Math.floor(pieces.length / 2) : -1
  let i = 0
  const next = () => {
    if (i === cutAt) {
      res.socket?.destroy()
      return
    }
    if (i >= pieces.length) {
      res.end(`${JSON.stringify({ model: body.model, message: { role: 'assistant', content: '' }, done: true, load_duration: 2_000_000, prompt_eval_count: 12, prompt_eval_duration: 6_000_000, eval_count: 5, eval_duration: 8_000_000, total_duration: 20_000_000 })}\n`)
      return
    }
    res.write(`${JSON.stringify({ model: body.model, message: { role: 'assistant', content: pieces[i++] }, done: false })}\n`)
    setTimeout(next, 2)
  }
  next()
}

export async function startFakeOllama(models: FakeModel[] = [
  { name: 'qwen-test:14b', digest: 'a'.repeat(64), capabilities: ['completion', 'tools'], context: 32768, parameterSize: '14.8B', family: 'qwen2' },
  { name: 'embed-test:latest', digest: 'b'.repeat(64), capabilities: ['embedding'], context: 8192, parameterSize: '137M', family: 'nomic-bert' },
]): Promise<FakeOllama> {
  const state = { mode: 'ok' as FakeMode, delayMs: 0, chats: 0 }
  const requests: RecordedRequest[] = []
  const fake = { loaded: [] } as unknown as FakeOllama

  const send = (res: ServerResponse, status: number, body: unknown) => {
    const text = typeof body === 'string' ? body : JSON.stringify(body)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(text)
  }

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const body = Buffer.concat(chunks).toString('utf8')
    requests.push({ method: req.method ?? '', path: req.url ?? '', headers: req.headers, body })
    if (state.mode === 'down') return send(res, 503, { error: 'unavailable' })
    // Proxy placé devant Ollama qui refuse le jeton porteur.
    if (state.mode === 'unauthorized') return send(res, 401, { error: 'unauthorized' })
    if (state.mode === 'slow' || state.delayMs) await new Promise(r => setTimeout(r, state.delayMs || 2000))
    if (req.url === '/api/version') return send(res, 200, { version: '0.12.3' })
    if (req.url === '/api/ps') return send(res, 200, { models: fake.loaded.map(m => ({ name: m.name, model: m.name, context_length: m.context_length })) })
    if (req.url === '/api/tags') {
      return send(res, 200, { models: fake.models.map(m => ({ name: m.name, model: m.name, digest: m.digest, size: 1 })) })
    }
    if (req.url === '/api/show') {
      const name = (JSON.parse(body) as { model: string }).model
      const m = fake.models.find(x => x.name === name)
      if (!m) return send(res, 404, { error: 'not found' })
      return send(res, 200, {
        capabilities: m.capabilities ?? ['completion'],
        details: { family: m.family ?? 'llama', parameter_size: m.parameterSize ?? '8.0B' },
        model_info: { 'general.architecture': m.family ?? 'llama', [`${m.family ?? 'llama'}.context_length`]: m.context ?? 8192 },
      })
    }
    if (req.url === '/api/embed') {
      const parsed = JSON.parse(body) as { model: string, input: string[] }
      const m = fake.models.find(x => x.name === parsed.model)
      if (!m || !(m.capabilities ?? []).includes('embedding')) return send(res, 404, { error: 'model not found' })
      if (state.mode === 'invalid-json') return send(res, 200, { model: parsed.model, embeddings: [[1, 2]] })
      return send(res, 200, { model: parsed.model, embeddings: parsed.input.map(t => fakeEmbedding(t)) })
    }
    if (req.url === '/api/chat' && state.mode === 'mute-chat') return
    if (req.url === '/api/chat' && (JSON.parse(body) as { stream?: boolean }).stream === true) {
      state.chats += 1
      const parsed = JSON.parse(body) as ChatBody & { format?: unknown }
      // Tâche à sortie structurée lue en flux : même contenu qu'en réponse unique.
      if (parsed.format) return streamText(res, parsed.model, jsonContent(parsed, state.mode))
      return streamAnswer(res, parsed as unknown as StreamBody, state.mode)
    }
    if (req.url === '/api/chat') {
      state.chats += 1
      const parsed = JSON.parse(body) as ChatBody
      const content = jsonContent(parsed, state.mode)
      return send(res, 200, { model: parsed.model, message: { role: 'assistant', content }, done: true, load_duration: 2_000_000, prompt_eval_count: 12, prompt_eval_duration: 6_000_000, eval_count: 5, eval_duration: 8_000_000, total_duration: 20_000_000 })
    }
    return send(res, 404, { error: 'unknown path' })
  }

  const server: Server = createServer((req, res) => {
    handle(req, res).catch(() => send(res, 500, { error: 'fake failure' }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  Object.assign(fake, {
    url: `http://127.0.0.1:${port}`,
    port,
    requests,
    models,
    chatCount: () => state.chats,
    close: () => new Promise<void>((resolve) => {
      server.closeAllConnections()
      server.close(() => resolve())
    }),
  })
  Object.defineProperty(fake, 'mode', {
    get: () => state.mode,
    set: (v: FakeMode) => {
      state.mode = v
    },
  })
  Object.defineProperty(fake, 'delayMs', {
    get: () => state.delayMs,
    set: (v: number) => {
      state.delayMs = v
    },
  })
  return fake
}
