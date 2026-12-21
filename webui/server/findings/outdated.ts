// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
/**
 * 1.3.8 : paquets obsolètes, signalés à chaque analyse.
 *
 * À partir des données déjà gardées par purl, sans requête de plus pendant
 * l'analyse :
 * - retard de version (package_latest, dépendances directes) : une version
 *   majeure de retard ou plus (`low`), ou une version mineure (`info`) ; un
 *   simple correctif de retard n'est pas signalé ; quand le SBOM ne dit pas
 *   quelles dépendances sont directes, seul le retard majeur l'est (1.4.6 :
 *   jugé par écosystème ; le runner marque les dépendances npm déclarées) ;
 * - signaux des registres (W9, package_signals) : version retirée (`medium`),
 *   paquet déprécié ou abandonné, dépôt archivé (`low`), pour toutes les
 *   dépendances.
 * Chaque cas devient un résultat de l'outil synthétique `scanoria-outdated`
 * (règles scanoria/outdated, scanoria/yanked, scanoria/deprecated,
 * scanoria/archived), un par paquet : l'empreinte ne dépend pas de la version
 * utilisée (sauf pour une version retirée), le tri reste après une montée de
 * version qui ne rattrape pas tout le retard.
 *
 * Catégorie `vuln-management` : famille « other » du gate, qui ne bloque
 * jamais par défaut. Calcul local, sans IA ni réseau.
 */
import { createHash } from 'node:crypto'
import type { Queryable } from '../utils/db'
import { basePurl } from '../sbom/ingest'
import { cleanSignals, type RegistrySignals } from '#shared/registry'
import type { ParsedFinding } from './parse'

export const OUTDATED_MODULE = 'scanoria-outdated'
export const OUTDATED_MODULE_VERSION = '1'

export interface OutdatedComponent {
  purl: string
  ecosystem: string
  name: string
  version: string | null
  paths: string[]
  direct: boolean | null
  latest_version: string | null
  latest_at: string | null
  signals: RegistrySignals | null
}

type SyntheticFinding = ParsedFinding & { severity: string }
type IngestFn = (q: Queryable, scanId: string, findings: SyntheticFinding[]) => Promise<{ count: number, newCount: number }>

// Préversion : alpha, bêta, rc, snapshot… (même liste que pkgdates.py).
const PRERELEASE_RE = /(?:^|[0-9.+_~-])(?:alpha|beta|rc|cr|pre|preview|snapshot|dev|nightly|canary|insiders|ea|milestone|m(?=[0-9])|a(?=[0-9])|b(?=[0-9]))/i
const NUMERIC_RE = /^v?(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?/i

/** [majeure, mineure, correctif] d'une version stable, ou null (préversion, forme inconnue). */
export function versionParts(v: string | null): [number, number, number] | null {
  if (!v) return null
  const s = v.trim()
  if (PRERELEASE_RE.test(s)) return null
  const m = NUMERIC_RE.exec(s)
  if (!m) return null
  return [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)]
}

export type Lag = 'major' | 'minor' | 'patch'

/**
 * Retard de la version utilisée sur la dernière version stable, ou null (à
 * jour, en avance, ou versions incomparables). En 0.x, une version mineure
 * compte comme majeure (elle peut casser, d'après le versionnage sémantique).
 */
export function lagOf(used: string | null, latest: string | null): Lag | null {
  const u = versionParts(used)
  const l = versionParts(latest)
  if (!u || !l) return null
  for (let i = 0; i < 3; i++) {
    if (u[i]! > l[i]!) return null
    if (u[i]! < l[i]!) {
      if (i === 0 || (i === 1 && u[0] === 0)) return 'major'
      return i === 1 ? 'minor' : 'patch'
    }
  }
  return null
}

const fp = (...parts: string[]) => createHash('sha256').update(['scanoria-outdated', ...parts].join('\u0000')).digest('hex')
const clip = (s: string, max: number) => (s.length > max ? `${s.slice(0, max - 1)}…` : s)

function base(c: OutdatedComponent, rule: string, severity: string, nativeSeverity: string, title: string, message: string, fingerprint: string): SyntheticFinding {
  return {
    fingerprint,
    tool: OUTDATED_MODULE,
    ruleId: rule,
    category: 'vuln-management',
    nativeSeverity,
    severity,
    title: clip(title, 500),
    message: clip(message, 4000),
    path: c.paths.find(Boolean) ?? null,
    startLine: null,
    endLine: null,
    snippet: null,
    cwe: ['CWE-1104'],
    vulnIds: [],
    package: { ecosystem: c.ecosystem, name: c.name, version: c.version, fixed: [] },
    malicious: false,
    secretType: null,
    historical: false,
    originCommit: null,
  }
}

/** Résultats « paquets obsolètes » d'un SBOM ; pur, testé sans base. */
export function buildOutdatedFindings(components: OutdatedComponent[]): SyntheticFinding[] {
  // 1.4.6 : connu par écosystème (le runner ne marque que npm).
  const knownIn = new Set(components.filter(c => c.direct !== null).map(c => c.ecosystem))
  const out = new Map<string, SyntheticFinding>()
  const add = (f: SyntheticFinding) => {
    const prev = out.get(f.fingerprint)
    // Même paquet en plusieurs versions : la plus ancienne (le plus grand retard) est gardée.
    if (!prev || (lagRank(f) > lagRank(prev))) out.set(f.fingerprint, f)
  }
  const sorted = [...components].sort((a, b) => a.purl.localeCompare(b.purl))
  for (const c of sorted) {
    const pkg = basePurl(c.purl) ?? c.purl
    const label = `${c.name}@${c.version ?? '?'}`
    const s = cleanSignals(c.signals)
    if (s?.yanked) {
      const why = s.yanked.reason && s.yanked.reason !== 'unpublished' && s.yanked.reason !== 'unlisted' ? ` Reason given: ${s.yanked.reason}.` : ''
      add(base(c, 'scanoria/yanked', 'medium', 'yanked', `Yanked version: ${label}`,
        `${label} was withdrawn from its registry by its publisher.${why} A withdrawn version can disappear from installs or hide a known problem: move to a version still published.`,
        fp('yanked', c.purl.toLowerCase())))
    }
    if (s?.deprecated) {
      const repl = s.deprecated.replacement ? ` Suggested replacement: ${s.deprecated.replacement}.` : ''
      const msg = s.deprecated.message && s.deprecated.message !== 'deprecated' && s.deprecated.message !== 'abandoned' ? ` Registry message: "${s.deprecated.message}".` : ''
      add(base(c, 'scanoria/deprecated', 'low', 'deprecated', `Deprecated package: ${c.name}`,
        `${label} is marked deprecated or abandoned by its registry: it will get no more fixes.${msg}${repl}`,
        fp('deprecated', pkg)))
    }
    if (s?.archived) {
      add(base(c, 'scanoria/archived', 'low', 'archived', `Archived upstream: ${c.name}`,
        `The source repository of ${label} is archived${s.archived.source === 'pypi' ? ' on PyPI' : ''}: the project is no longer maintained. Plan a replacement.`,
        fp('archived', pkg)))
    }
    const directKnown = knownIn.has(c.ecosystem)
    if (c.direct === true || !directKnown) {
      const lag = lagOf(c.version, c.latest_version)
      if (lag === 'major' || (lag === 'minor' && directKnown)) {
        const when = c.latest_at ? ` (published ${c.latest_at.slice(0, 10)})` : ''
        const f = base(c, 'scanoria/outdated', lag === 'major' ? 'low' : 'info', lag === 'major' ? 'major-behind' : 'minor-behind',
          `Outdated dependency: ${label}, latest ${c.latest_version}`,
          `${label} is ${lag === 'major' ? 'at least one major version' : 'one or more minor versions'} behind the latest stable release ${c.latest_version}${when}. Older versions stop receiving fixes first; upgrading regularly keeps future security updates small.`,
          fp('outdated', pkg))
        add(f)
      }
    }
  }
  return [...out.values()].sort((a, b) => a.ruleId.localeCompare(b.ruleId) || (a.package?.name ?? '').localeCompare(b.package?.name ?? ''))
}

function lagRank(f: SyntheticFinding): number {
  return f.nativeSeverity === 'major-behind' ? 2 : f.nativeSeverity === 'minor-behind' ? 1 : 0
}

/** Âge au-delà duquel une dernière version n'est plus une référence (relue tous les 7 jours). */
const LATEST_MAX_AGE = `interval '14 days'`

interface StoredFinding {
  fingerprint: string
  rule_id: string
  category: string
  severity: string
  native_severity: string | null
  title: string
  message: string | null
  path: string | null
  cwe: string[]
  package: { ecosystem: string, name: string, version: string | null } | null
}

/**
 * Enregistre les paquets obsolètes d'une analyse, avant le calcul de
 * « nouveau » et de « corrigé » (contrat 5). Le module synthétique n'est
 * inscrit dans scan_modules que si l'appliance sait déjà quelque chose des
 * composants (dernière version ou signaux) : hors ligne, rien n'est déclaré
 * corrigé faute d'avoir été regardé. Un composant pas encore regardé (nouvelle
 * version dont le registre n'a pas encore répondu, demande inachevée) garde
 * les résultats encore ouverts de son paquet, repris tels quels : ils ne sont
 * jamais déclarés corrigés sans avoir été revus.
 */
export async function recordOutdatedFindings(q: Queryable, scanId: string, ingest: IngestFn, now = new Date()): Promise<number | null> {
  const s = await q.query<{ project_id: string, trigger: string, source: string }>(
    `SELECT project_id, trigger, (CASE WHEN trigger = 'recorrelate' THEN sbom_source ELSE id END)::text AS source
       FROM scans WHERE id = $1`, [scanId])
  const scan = s.rows[0]
  if (!scan || scan.trigger === 'trial' || scan.trigger === 'external' || !scan.source) return null
  const comps = await q.query<OutdatedComponent & { latest_known: boolean, signals_known: boolean }>(
    `SELECT c.purl, c.ecosystem, c.name, c.version, c.paths, c.direct,
            CASE WHEN pl.answered AND pl.checked_at > now() - ${LATEST_MAX_AGE} THEN pl.latest_version END AS latest_version,
            to_char(pl.latest_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS latest_at,
            ps.signals,
            COALESCE(pl.answered AND pl.checked_at > now() - ${LATEST_MAX_AGE}, false) AS latest_known,
            (ps.purl IS NOT NULL) AS signals_known
       FROM sbom_components c
       LEFT JOIN package_latest pl ON pl.purl = c.purl
       LEFT JOIN package_signals ps ON ps.purl = c.purl
      WHERE c.scan_id = $1 AND c.project_id = $2 AND c.version IS NOT NULL`, [scan.source, scan.project_id])
  if (!comps.rows.some(c => c.latest_known || c.signals_known)) return null
  const findings = buildOutdatedFindings(comps.rows)
  const produced = new Set(findings.map(f => f.fingerprint))

  // Composants pas encore regardés : leurs résultats ouverts sont repris.
  const knownIn = new Set(comps.rows.filter(c => c.direct !== null).map(c => c.ecosystem))
  const unseen = comps.rows.filter(c => !c.signals_known || (!c.latest_known && (c.direct === true || !knownIn.has(c.ecosystem))))
  if (unseen.length) {
    const open = await q.query<StoredFinding>(
      `SELECT f.fingerprint, f.rule_id, f.category, f.severity, f.native_severity, f.title, f.message, f.path, f.cwe, f.package
         FROM findings f
        WHERE f.project_id = $1 AND f.tool = $2 AND f.status <> 'fixed'
          AND (f.package ->> 'ecosystem', lower(f.package ->> 'name')) IN
              (SELECT u.eco, lower(u.name) FROM unnest($3::text[], $4::text[]) AS u(eco, name))`,
      [scan.project_id, OUTDATED_MODULE, unseen.map(c => c.ecosystem), unseen.map(c => c.name)])
    for (const f of open.rows) {
      if (produced.has(f.fingerprint) || !f.package) continue
      const c = unseen.find(u => u.ecosystem === f.package!.ecosystem && u.name.toLowerCase() === f.package!.name.toLowerCase())
      if (!c) continue
      const latestRule = f.rule_id === 'scanoria/outdated'
      if (latestRule ? c.latest_known : c.signals_known) continue
      // Une version retirée ne concerne que sa version : une autre version la corrige.
      if (f.rule_id === 'scanoria/yanked' && f.package.version !== c.version) continue
      produced.add(f.fingerprint)
      findings.push({
        fingerprint: f.fingerprint, tool: OUTDATED_MODULE, ruleId: f.rule_id, category: f.category,
        nativeSeverity: f.native_severity ?? f.severity, severity: f.severity, title: f.title, message: f.message ?? '',
        path: f.path, startLine: null, endLine: null, snippet: null, cwe: f.cwe, vulnIds: [],
        package: { ecosystem: f.package.ecosystem, name: f.package.name, version: f.package.version, fixed: [] },
        malicious: false, secretType: null, historical: false, originCommit: null,
      })
    }
  }
  const res = await ingest(q, scanId, findings)
  await q.query(
    `INSERT INTO scan_modules (scan_id, module_id, module_version, feeds, status, results_count, attempts, started_at, finished_at, duration_ms)
     VALUES ($1, $2, $3, '[]'::jsonb, 'ok', $4, 1, $5, $5, 0)
     ON CONFLICT (scan_id, module_id) DO UPDATE SET status = 'ok', results_count = EXCLUDED.results_count, finished_at = EXCLUDED.finished_at`,
    [scanId, OUTDATED_MODULE, OUTDATED_MODULE_VERSION, res.count, now])
  return res.count
}
