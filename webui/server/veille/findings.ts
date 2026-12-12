// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (docs/VEILLE.md) : résultats de dépendance ouverts, avec ce que la
// veille sait de leur avis (EPSS, KEV, maturité W7, indice W14, retrait W15,
// alias, chemin d'attaque P2 ; 1.3.3 : publications du CERT-FR ; 1.3.4 : avis
// CSAF des éditeurs et leurs déclarations « non affecté »). Lus par la page Veille (W12) et l'alerte
// immédiate (W13) ; aucune donnée n'est recalculée hors de ces sources.

import type { Queryable } from '../utils/db'
import { EFFECTIVE_STATUS } from '../findings/triage'
import { intelJoin, threatSql } from '../intel/lookup'
import { purlType, watchMatches, type WatchTarget } from '#shared/veille'
import { vendorNotAffectedSql } from './csaf'

export interface VeilleFindingRow {
  id: string
  project_id: string
  project_slug: string
  project_name: string
  tool: string
  rule_id: string
  severity: string
  title: string
  status: string
  vuln_ids: string[]
  aliases: string[]
  package: { ecosystem?: string | null, name?: string, version?: string | null, fixed?: string[] } | null
  malicious: boolean
  owners: string[]
  kev: boolean
  exploited: boolean
  maturity: number | null
  epss: number | null
  threat: number | null
  withdrawn: boolean
  attack_path: boolean
  /** 1.3.3 (W5) : publications du CERT-FR qui citent l'un des identifiants, les plus récentes d'abord (5 au plus), et leur date de révision. */
  certfr: string[]
  certfr_dates: string[]
  /** 1.3.4 (W6) : avis CSAF des éditeurs qui citent l'une des CVE, les plus récents d'abord (5 au plus). */
  csaf: { publisher: string, id: string, url: string, released: string }[]
  /** Un éditeur déclare le paquet, dans cette version, « non affecté » par l'une des CVE (information). */
  vendor_not_affected: boolean
  first_seen_at: Date
  activity_at: Date
  /** Résultat d'une personne d'après CODEOWNERS (F6), quand un compte est donné. */
  owned: boolean
}

/** Haut risque (W13) en SQL : paquet malveillant, exploitation avérée ou exploit outillé ; jamais un avis retiré, sauf MAL-. */
export const HIGH_RISK_SQL = `(f.malicious OR ((intel.exploited OR COALESCE(intel.maturity, 0) >= 2)
      AND NOT EXISTS (SELECT 1 FROM advisories_withdrawn w WHERE w.advisory_id = f.rule_id)))`

/** Résultats de dépendance (vulnérabilités) ouverts d'un projet actif. */
export const OPEN_VULN_SQL = `p.archived_at IS NULL AND cardinality(f.vuln_ids) > 0
      AND f.category IN ('sca', 'container', 'sbom') AND (${EFFECTIVE_STATUS}) IN ('new', 'confirmed')`

/**
 * Colonnes communes. $1 : compte (bigint ou NULL), $2 : ses alias CODEOWNERS
 * (ownerAliases). « activity_at » : dernière nouvelle de l'avis pour nos
 * projets (résultat apparu, avis modifié ou retiré dans OSV, entrée au KEV).
 */
export function veilleColumns(): string {
  return `f.id::text, f.project_id::text, p.slug AS project_slug, p.name AS project_name, f.tool, f.rule_id, f.severity,
       f.title, (${EFFECTIVE_STATUS}) AS status, f.vuln_ids, f.package, f.malicious, f.owners,
       intel.kev, intel.exploited, intel.maturity, round(intel.epss::numeric, 6)::float8 AS epss,
       ${threatSql('intel', 'fc.score')} AS threat,
       EXISTS (SELECT 1 FROM advisories_withdrawn w WHERE w.advisory_id = f.rule_id) AS withdrawn,
       EXISTS (SELECT 1 FROM critical_paths cp WHERE cp.finding_id = f.id AND cp.scan_id = f.last_scan_id) AS attack_path,
       ARRAY(SELECT DISTINCT a FROM vuln_intel vi, unnest(vi.aliases || ARRAY[vi.euvd->>'euvd_id']) a
              WHERE vi.vuln_id = ANY (ARRAY(SELECT upper(v) FROM unnest(f.vuln_ids) AS v)) AND a IS NOT NULL LIMIT 30) AS aliases,
       ARRAY(SELECT cp.ref FROM certfr_publications cp WHERE cp.cves && ARRAY(SELECT upper(v) FROM unnest(f.vuln_ids) AS v)
              ORDER BY cp.revised_on DESC, cp.ref DESC LIMIT 5) AS certfr,
       ARRAY(SELECT to_char(cp.revised_on, 'YYYY-MM-DD') FROM certfr_publications cp WHERE cp.cves && ARRAY(SELECT upper(v) FROM unnest(f.vuln_ids) AS v)
              ORDER BY cp.revised_on DESC, cp.ref DESC LIMIT 5) AS certfr_dates,
       COALESCE((SELECT jsonb_agg(s.x ORDER BY s.x->>'released' DESC, s.x->>'url') FROM (
          SELECT jsonb_build_object('publisher', d.publisher, 'id', d.doc_id, 'url', d.url, 'released', to_char(d.released_on, 'YYYY-MM-DD')) AS x
            FROM csaf_documents d WHERE d.cves && ARRAY(SELECT upper(v) FROM unnest(f.vuln_ids) AS v)
           ORDER BY d.released_on DESC, d.url LIMIT 5) s), '[]'::jsonb) AS csaf,
       (f.package->>'name' IS NOT NULL AND f.package->>'version' IS NOT NULL AND ${vendorNotAffectedSql('f')}) AS vendor_not_affected,
       f.created_at AS first_seen_at,
       GREATEST(f.created_at,
                (SELECT max(ae.seen_at) FROM advisory_events ae WHERE ae.advisory_id = ANY (f.vuln_ids) OR ae.aliases && f.vuln_ids),
                intel.kev_added::date::timestamptz,
                (SELECT max(cp.revised_on)::timestamptz FROM certfr_publications cp
                  WHERE cp.cves && ARRAY(SELECT upper(v) FROM unnest(f.vuln_ids) AS v)),
                (SELECT max(d.released_on)::timestamptz FROM csaf_documents d
                  WHERE d.cves && ARRAY(SELECT upper(v) FROM unnest(f.vuln_ids) AS v))) AS activity_at,
       ($1::bigint IS NOT NULL AND EXISTS (SELECT 1 FROM unnest(f.owners) o
          WHERE lower(o) = ANY ($2::text[])
             OR EXISTS (SELECT 1 FROM owner_mappings m WHERE m.user_id = $1 AND lower(m.owner) = lower(o)
                          AND (m.project_id IS NULL OR m.project_id = f.project_id)))) AS owned`
}

export function veilleFrom(): string {
  return `FROM findings f JOIN projects p ON p.id = f.project_id
       LEFT JOIN finding_criticality fc ON fc.finding_id = f.id AND fc.scan_id = f.last_scan_id
       ${intelJoin('f')}`
}

/** Identifiants d'avis d'un résultat (les siens, puis les alias connus de la veille). */
export function findingIds(f: Pick<VeilleFindingRow, 'vuln_ids' | 'aliases'>): string[] {
  return [...f.vuln_ids, ...f.aliases]
}

/** Composant suivi par cette personne (W17) : nom, écosystème facultatif, ou éditeur. */
export function watchedBy(f: Pick<VeilleFindingRow, 'package'>, watches: readonly WatchTarget[]): boolean {
  if (!f.package?.name || !watches.length) return false
  return watches.some(w => watchMatches(w, f.package!.ecosystem ?? null, f.package!.name))
}

export interface WatchRow extends WatchTarget { user_id: number }

/** Cibles suivies : d'une personne, ou de toutes (public d'une alerte). */
export async function loadWatches(db: Queryable, userId?: number): Promise<WatchRow[]> {
  const r = await db.query<{ user_id: string, kind: 'component' | 'vendor', ecosystem: string | null, name: string }>(
    `SELECT w.user_id::text, w.kind, w.ecosystem, w.name FROM veille_watches w JOIN users u ON u.id = w.user_id
      WHERE u.is_active AND ($1::bigint IS NULL OR w.user_id = $1) ORDER BY w.user_id, w.created_at LIMIT 20000`, [userId ?? null])
  return r.rows.map(x => ({ user_id: Number(x.user_id), kind: x.kind, ecosystem: x.ecosystem, name: x.name }))
}

/** Écosystème d'un résultat sous forme de type de purl (affichage). */
export function findingEcosystem(f: Pick<VeilleFindingRow, 'package'>): string | null {
  return purlType(f.package?.ecosystem ?? null)
}
