// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Couverture réelle du code (1.6.6, Q2) : quels outils ont vraiment des règles pour
// un langage, combien par type de faille, et si les défauts témoins ont été trouvés.
// Un langage sans règle n'est jamais « sans risque » : il est dit non couvert.

/** Familles affichées ; les autres CWE comptent dans le total des règles seulement. */
export const FLAW_FAMILIES = {
  sql: ['CWE-89', 'CWE-564', 'CWE-943'],
  command: ['CWE-77', 'CWE-78'],
  code: ['CWE-94', 'CWE-95', 'CWE-96', 'CWE-98'],
  xss: ['CWE-79', 'CWE-80'],
  path: ['CWE-22', 'CWE-23', 'CWE-73'],
  ssrf: ['CWE-918'],
  deserialization: ['CWE-502'],
  redirect: ['CWE-601'],
  tls: ['CWE-295'],
} as const
export type FlawFamily = keyof typeof FLAW_FAMILIES
export const FLAWS = Object.keys(FLAW_FAMILIES) as FlawFamily[]

/** Modules dont l'enveloppe (sast_run.py) mesure les règles chargées. */
export const MEASURED_MODULES: readonly string[] = ['opengrep', 'semgrep']

/**
 * Langages des modules officiels qui analysent du code avec leurs propres règles, sans les
 * compter. sonar-scanner : le scanner générique ne lit ni C# ni VB.NET (scanner .NET), ni Rust
 * (Clippy). Opengrep : règles maison, quand sa mesure manque.
 */
export const DECLARED_LANGUAGES: Readonly<Record<string, readonly string[]>> = {
  'opengrep': ['python', 'javascript', 'typescript', 'java', 'go', 'php'],
  'sonar-scanner': ['java', 'javascript', 'typescript', 'python', 'go', 'php', 'kotlin', 'ruby', 'scala', 'hcl'],
  'bandit': ['python'],
  'shellcheck': ['shell'],
  'checkov': ['hcl'],
}

export interface MeasuredLanguage {
  rules: number
  cwes: Record<string, number>
  witness?: { dir: string, found: Record<string, boolean> }
}
export interface MeasuredCoverage {
  languages: Record<string, MeasuredLanguage>
  unread_rules: number
  witness: 'done' | 'failed'
}
/** languages 'any' : outil pas encore terminé, rien n'est conclu contre lui. */
export interface CodeTool { id: string, languages: string[] | 'any', measured?: MeasuredCoverage }

export type WitnessState = 'found' | 'partial' | 'missed'
export interface LanguageCoverage {
  language: string
  files: number | null
  covered: boolean
  tools: { id: string, rules: number | null }[]
  /** Nombre de règles par famille ; null : seuls des outils au nombre inconnu lisent ce langage. */
  flaws: Record<FlawFamily, { rules: number | null, witness: WitnessState | null }>
  witness: { module: string, dir: string, found: number, total: number } | null
  /** Modules du catalogue qui couvriraient le langage. */
  suggested: string[]
  /** Outils qui ont des règles pour ce langage mais n'ont pas abouti dans cette analyse. */
  failed: string[]
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
const count = (v: unknown): number | null => (typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= 1_000_000 ? v : null)
const LANGUAGE_RE = /^[a-z][a-z0-9+#_-]{0,31}$/
const CWE_RE = /^CWE-\d{1,5}$/

/** Lecture bornée de properties.scanoria.code_coverage ; null si absente ou illisible. */
export function parseMeasuredCoverage(v: unknown): MeasuredCoverage | null {
  if (!isObj(v) || !isObj(v.languages)) return null
  const languages: Record<string, MeasuredLanguage> = {}
  for (const [language, raw] of Object.entries(v.languages).slice(0, 100)) {
    const rules = isObj(raw) ? count(raw.rules) : null
    if (!LANGUAGE_RE.test(language) || !isObj(raw) || !rules) continue
    const cwes: Record<string, number> = {}
    for (const [cwe, n] of Object.entries(isObj(raw.cwes) ? raw.cwes : {}).slice(0, 200)) {
      const c = count(n)
      if (CWE_RE.test(cwe) && c) cwes[cwe] = c
    }
    const w = isObj(raw.witness) && isObj(raw.witness.found) && typeof raw.witness.dir === 'string' ? raw.witness : null
    const found = w ? Object.fromEntries(Object.entries(w.found as Record<string, unknown>).slice(0, 50).filter((e): e is [string, boolean] => CWE_RE.test(e[0]) && typeof e[1] === 'boolean')) : {}
    languages[language] = { rules, cwes, ...(w && Object.keys(found).length ? { witness: { dir: (w.dir as string).slice(0, 1024), found } } : {}) }
  }
  return { languages, unread_rules: count(v.unread_rules) ?? 0, witness: v.witness === 'done' ? 'done' : 'failed' }
}

/** Mesure d'un module rangée sous scans.coverage.code. */
export function readMeasured(code: unknown, moduleId: string): MeasuredCoverage | null {
  return isObj(code) && Object.hasOwn(code, moduleId) ? parseMeasuredCoverage(code[moduleId]) : null
}

export function coveringTool(tool: CodeTool, language: string): boolean {
  return tool.languages === 'any' || tool.languages.includes(language)
}

export function languageCoverage(l: { language: string, files?: number }, tools: CodeTool[], suggested: string[], failed: string[] = []): LanguageCoverage {
  const covering = tools.filter(t => coveringTool(t, l.language))
  const measured = covering.flatMap(t => (t.measured?.languages[l.language] ? [{ id: t.id, m: t.measured.languages[l.language]! }] : []))
  const hasUnknown = covering.length > measured.length
  const seen = measured.find(x => x.m.witness)
  const flaws = Object.fromEntries(FLAWS.map((f) => {
    const cwes: readonly string[] = FLAW_FAMILIES[f]
    const rules = measured.reduce((n, { m }) => n + cwes.reduce((k, c) => k + (m.cwes[c] ?? 0), 0), 0)
    const hits = cwes.flatMap(c => (seen && c in seen.m.witness!.found ? [seen.m.witness!.found[c]!] : []))
    const witness: WitnessState | null = !hits.length ? null : hits.every(Boolean) ? 'found' : hits.some(Boolean) ? 'partial' : 'missed'
    return [f, { rules: !rules && hasUnknown ? null : rules, witness }]
  })) as LanguageCoverage['flaws']
  const states = seen ? Object.values(seen.m.witness!.found) : []
  return {
    language: l.language,
    files: l.files ?? null,
    covered: covering.length > 0,
    tools: covering.map(t => ({ id: t.id, rules: t.measured?.languages[l.language]?.rules ?? null })),
    flaws,
    witness: seen ? { module: seen.id, dir: seen.m.witness!.dir, found: states.filter(Boolean).length, total: states.length } : null,
    suggested: covering.length ? [] : suggested.filter(id => !failed.includes(id)),
    failed,
  }
}
