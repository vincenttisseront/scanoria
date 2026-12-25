// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (docs/VEILLE.md) : regroupement des avis par alias (W12), raisons
// d'une alerte immédiate (W13), cibles suivies (W17) et sources de veille qui
// couvrent un type de composant (W20). Sans dépendance : partagé par le
// serveur, la console et les tests.

/** W13 : raisons d'une alerte immédiate, de la plus grave à la moins grave. */
export const ALERT_REASONS = ['malicious', 'exploited', 'weaponized'] as const
export type AlertReason = (typeof ALERT_REASONS)[number]

/**
 * Raisons d'alerte d'un résultat : paquet malveillant (H4), exploitation
 * avérée (KEV de la CISA, KEV de l'ENISA, SSVC « active ») ou exploit outillé
 * (maturité 2, W7). Un avis retiré (W15) n'alerte jamais, sauf un avis MAL-.
 */
export function alertReasons(f: { malicious: boolean, exploited: boolean, maturity: number | null, withdrawn?: boolean }): AlertReason[] {
  const out: AlertReason[] = []
  if (f.malicious) out.push('malicious')
  if (f.withdrawn && !f.malicious) return []
  if (f.exploited) out.push('exploited')
  else if (f.maturity !== null && f.maturity >= 2) out.push('weaponized')
  return out
}

/** Raisons nouvelles par rapport à celles déjà signalées. */
export function newReasons(current: readonly string[], known: readonly string[]): AlertReason[] {
  const seen = new Set(known)
  return ALERT_REASONS.filter(r => current.includes(r) && !seen.has(r))
}

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/

/** Rang d'un identifiant d'avis pour le choix du nom canonique (W12). */
function idRank(raw: string): number {
  const id = raw.toUpperCase()
  if (id.startsWith('CVE-')) return 0
  if (id.startsWith('GHSA-')) return 1
  if (id.startsWith('EUVD-')) return 2
  if (id.startsWith('CERTFR-')) return 3
  if (id.startsWith('MAL-')) return 4
  return 5
}

/** Nom canonique d'un ensemble d'alias : CVE, puis GHSA, EUVD, CERTFR, MAL, autre ; le plus petit de son rang. */
export function canonicalId(ids: Iterable<string>): string | null {
  let best: string | null = null
  for (const id of ids) {
    if (!ID_RE.test(id)) continue
    if (best === null) {
      best = id
      continue
    }
    const a = idRank(id)
    const b = idRank(best)
    if (a < b || (a === b && id.toUpperCase().localeCompare(best.toUpperCase(), 'en') < 0)) best = id
  }
  return best
}

/** Identifiant sans espace autour ; null s'il n'a pas la forme d'un avis. La casse est gardée (GHSA en minuscules). */
export function normalizeId(id: unknown): string | null {
  if (typeof id !== 'string') return null
  const v = id.trim()
  return ID_RE.test(v) ? v : null
}

/**
 * W12 : regroupe des éléments par alias. Deux éléments qui partagent un
 * identifiant (CVE, GHSA, EUVD, CERTFR, OSV…) sont dans le même groupe, de
 * proche en proche. Rend pour chaque groupe son nom canonique, ses
 * identifiants triés et ses éléments, dans l'ordre d'entrée.
 */
export function groupByAliases<T>(items: readonly T[], idsOf: (item: T) => Iterable<string>): { key: string, ids: string[], items: T[] }[] {
  const parent = new Map<string, string>()
  const find = (x: string): string => {
    let r = x
    while (parent.get(r) !== r) r = parent.get(r)!
    let c = x
    while (parent.get(c) !== r) {
      const next = parent.get(c)!
      parent.set(c, r)
      c = next
    }
    return r
  }
  const union = (a: string, b: string) => {
    const ra = find(a)
    const rb = find(b)
    if (ra !== rb) parent.set(rb, ra)
  }
  // Comparaison sans la casse ; affichage sous la première forme rencontrée.
  const display = new Map<string, string>()
  const idsByItem: string[][] = []
  for (const it of items) {
    const ids: string[] = []
    for (const raw of idsOf(it)) {
      const v = normalizeId(raw)
      if (v === null) continue
      const k = v.toUpperCase()
      if (!display.has(k)) display.set(k, v)
      if (!ids.includes(k)) ids.push(k)
    }
    idsByItem.push(ids)
    for (const id of ids) if (!parent.has(id)) parent.set(id, id)
    for (let i = 1; i < ids.length; i++) union(ids[0]!, ids[i]!)
  }
  const groups = new Map<string, { ids: Set<string>, items: T[] }>()
  items.forEach((it, i) => {
    const ids = idsByItem[i]!
    if (!ids.length) return
    const root = find(ids[0]!)
    const g = groups.get(root) ?? { ids: new Set<string>(), items: [] }
    for (const id of ids) g.ids.add(id)
    g.items.push(it)
    groups.set(root, g)
  })
  return [...groups.values()].map((g) => {
    const ids = [...g.ids].sort((a, b) => idRank(a) - idRank(b) || a.localeCompare(b, 'en')).map(k => display.get(k)!)
    return { key: canonicalId(ids)!, ids, items: g.items }
  })
}

// ---- types de composants (purl) ---------------------------------------------------------

/**
 * Écosystème d'un résultat ou d'un composant → type de purl. Les scanners
 * écrivent tantôt le nom OSV (« PyPI », « crates.io »), tantôt le type de purl.
 */
export const ECOSYSTEM_TO_PURL: Readonly<Record<string, string>> = {
  'npm': 'npm', 'pypi': 'pypi', 'go': 'golang', 'golang': 'golang', 'maven': 'maven',
  'crates.io': 'cargo', 'cargo': 'cargo', 'nuget': 'nuget', 'rubygems': 'gem', 'gem': 'gem',
  'packagist': 'composer', 'composer': 'composer', 'github actions': 'github', 'github': 'github',
  'hex': 'hex', 'pub': 'pub', 'swifturl': 'swift', 'swift': 'swift', 'hackage': 'hackage', 'cran': 'cran',
  'debian': 'deb', 'ubuntu': 'deb', 'deb': 'deb', 'alpine': 'apk', 'apk': 'apk', 'wolfi': 'apk', 'rpm': 'rpm',
  'red hat': 'rpm', 'rocky linux': 'rpm', 'almalinux': 'rpm', 'conan': 'conan', 'cocoapods': 'cocoapods',
}

export function purlType(ecosystem: unknown): string | null {
  if (typeof ecosystem !== 'string') return null
  const v = ecosystem.trim().toLowerCase()
  if (!v) return null
  const known = Object.hasOwn(ECOSYSTEM_TO_PURL, v) ? ECOSYSTEM_TO_PURL[v] : undefined
  if (known) return known
  return /^[a-z0-9][a-z0-9.+-]{0,31}$/.test(v) ? v : null
}

/** W6 : types de purl des paquets de système, comparés par leur nom seul (l'espace de noms y est la distribution). */
export const OS_PURL_TYPES: readonly string[] = ['rpm', 'deb', 'apk', 'alpm']

/** W6 : version comparée à une déclaration d'éditeur : sans époque (« 1: »), sans « v » initial devant un chiffre. */
export function vexVersion(v: unknown): string | null {
  if (typeof v !== 'string') return null
  const s = v.trim().replace(/^[0-9]+:/, '').replace(/^v(?=[0-9])/, '')
  return /^\S{1,128}$/.test(s) ? s : null
}

/** Nom d'un composant comparé entre outils : minuscules, « : » (groupe Maven) remplacé par « / ». */
export function watchName(name: unknown): string | null {
  if (typeof name !== 'string') return null
  const v = name.trim().toLowerCase().replace(/:/g, '/')
  return /^[^\s]{1,255}$/.test(v) ? v : null
}

/** W17 : cible suivie par une personne. Un éditeur est un préfixe de nom (groupe Maven, portée npm, module Go). */
export interface WatchTarget { kind: 'component' | 'vendor', ecosystem: string | null, name: string }

/** Vrai si le composant (écosystème, nom) relève de la cible. */
export function watchMatches(w: WatchTarget, ecosystem: unknown, name: unknown): boolean {
  const n = watchName(name)
  if (!n) return false
  const t = purlType(ecosystem)
  if (w.ecosystem && t && t !== w.ecosystem) return false
  return w.kind === 'component' ? n === w.name : n.startsWith(`${w.name}/`)
}

// ---- W19 : bases de veille, âge et seuil ---------------------------------------------

/**
 * 1.3.6 (W19) : bases de veille, celles qu'un lot hors ligne « veille »
 * transporte (même liste que les formats du helper, bundle.VEILLE_FORMATS,
 * vérifiée par les tests). Les bases des scanners (trivy-db, grype-db)
 * suivent leurs scanners.
 */
export const WATCH_FEEDS = ['osv-db', 'epss', 'kev', 'eol', 'cvelist', 'euvd', 'exploitdb', 'metasploit-meta', 'nuclei-cves', 'cert-fr', 'nvd-cpe', 'csaf', 'retire-db'] as const

/** W19 (G16) : instantané pris sans pouvoir lire l'état des bases ; le gate les compte toutes sans date (G13). */
export const WATCH_FEEDS_UNKNOWN = '*'

/** Seuil par défaut d'une base sans âge maximal déclaré : FEED_ALERT_DAYS (analysis.ts, G16), vérifié par les tests. */
export const FEED_DEFAULT_MAX_AGE_DAYS = 7

/** Âge d'une base en jours entiers (null sans date). */
export function feedAgeDays(updatedAt: string | null | undefined, now = Date.now()): number | null {
  const t = updatedAt ? Date.parse(updatedAt) : Number.NaN
  return Number.isFinite(t) ? Math.max(0, Math.floor((now - t) / 86_400_000)) : null
}

/**
 * W19 : une base est à jour tant que son âge ne dépasse pas son seuil (âge
 * maximal du manifeste, sinon 7 jours, comme G16) ; sans date, jamais à jour.
 */
export function feedFresh(f: { updated_at?: string | null, max_age_days?: number | null } | null | undefined, now = Date.now()): boolean {
  const t = f?.updated_at ? Date.parse(f.updated_at) : Number.NaN
  // Même calcul que G16 (gates/evaluate.ts, freshnessReasons) : âge en jours non arrondi.
  return Number.isFinite(t) && (now - t) / 86_400_000 <= (f?.max_age_days ?? FEED_DEFAULT_MAX_AGE_DAYS)
}

// ---- W20 : sources qui couvrent un type de composant ------------------------------------

/**
 * Sources de veille qui rapprochent un composant d'un avis, par type de purl :
 * un scanner et sa base (installés, base utilisable). Listes tirées des
 * documentations amont (couverture de Trivy, écosystèmes de Grype) et, pour
 * OSV, des écosystèmes effectivement téléchargés par le module osv-db.
 * Dependency-Track n'est pas compté : sa couverture dépend de ses propres
 * analyseurs, que la console ne lit pas. 1.3.3 (W3) : le NVD (feed nvd-cpe)
 * couvre les composants « generic » qui ont un CPE et une version, comparés
 * par la console elle-même (findings/nvd.ts, sans scanner) : type CPE_TYPE.
 */
export const WATCH_SOURCES = ['osv', 'trivy', 'grype', 'nvd'] as const
export type WatchSource = (typeof WATCH_SOURCES)[number]

export const SOURCE_MODULES: Record<WatchSource, { scanner: string | null, feed: string }> = {
  osv: { scanner: 'osv-scanner', feed: 'osv-db' },
  trivy: { scanner: 'trivy', feed: 'trivy-db' },
  grype: { scanner: 'grype', feed: 'grype-db' },
  nvd: { scanner: null, feed: 'nvd-cpe' },
}

/** Type de couverture d'un composant « generic » rapprochable par CPE (W3). */
export const CPE_TYPE = 'generic-cpe'

export const TRIVY_TYPES: readonly string[] = [
  'apk', 'deb', 'rpm', 'npm', 'pypi', 'golang', 'maven', 'cargo', 'nuget', 'gem', 'composer',
  'conan', 'pub', 'hex', 'swift', 'cocoapods',
]
export const GRYPE_TYPES: readonly string[] = [
  'apk', 'deb', 'rpm', 'alpm', 'npm', 'pypi', 'golang', 'maven', 'cargo', 'nuget', 'gem', 'composer',
  'pub', 'swift', 'github',
]

/** Écosystème OSV → type de purl (sbom_components.ecosystem). */
export const OSV_TO_PURL: Record<string, string> = {
  'npm': 'npm', 'PyPI': 'pypi', 'Go': 'golang', 'Maven': 'maven', 'crates.io': 'cargo', 'NuGet': 'nuget',
  'RubyGems': 'gem', 'Packagist': 'composer', 'GitHub Actions': 'github', 'Hex': 'hex', 'Pub': 'pub',
  'SwiftURL': 'swift', 'Hackage': 'hackage', 'CRAN': 'cran',
}

/** Écosystèmes de distributions d'OSV (« Debian:12 » compris) : couverture seulement, pas de re-corrélation ciblée. */
const OSV_OS_TO_PURL: Record<string, string> = {
  'Debian': 'deb', 'Ubuntu': 'deb', 'Alpine': 'apk', 'Wolfi': 'apk', 'Chainguard': 'apk',
  'Red Hat': 'rpm', 'Rocky Linux': 'rpm', 'AlmaLinux': 'rpm', 'openSUSE': 'rpm', 'SUSE': 'rpm', 'Mageia': 'rpm',
}

/** Type de purl d'un écosystème OSV téléchargé, version de distribution ignorée. */
export function osvPurlType(ecosystem: string): string | null {
  const base = ecosystem.split(':')[0]!.trim()
  return OSV_TO_PURL[ecosystem] ?? OSV_TO_PURL[base] ?? OSV_OS_TO_PURL[base] ?? null
}

/** Types de purl couverts par chaque source active (osvEcosystems : écosystèmes OSV téléchargés). */
export function sourceTypes(active: readonly WatchSource[], osvEcosystems: readonly string[]): Map<WatchSource, Set<string>> {
  const out = new Map<WatchSource, Set<string>>()
  for (const s of active) {
    if (s === 'osv') out.set(s, new Set(osvEcosystems.map(osvPurlType).filter((x): x is string => !!x)))
    else if (s === 'nvd') out.set(s, new Set([CPE_TYPE]))
    else out.set(s, new Set(s === 'trivy' ? TRIVY_TYPES : GRYPE_TYPES))
  }
  return out
}

/** Sources qui couvrent un type de purl, dans l'ordre de WATCH_SOURCES. */
export function coveringSources(type: string, types: Map<WatchSource, Set<string>>): WatchSource[] {
  return WATCH_SOURCES.filter(s => types.get(s)?.has(type) === true)
}
