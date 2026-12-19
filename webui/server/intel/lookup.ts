// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H3 : EPSS et KEV d'un résultat, lus dans vuln_intel. Les alias se résolvent
// par findings.vuln_ids : un résultat GHSA ou OSV qui cite son CVE en alias
// prend l'EPSS et le KEV de ce CVE (le plus haut si plusieurs CVE). 1.3.1 :
// maturité d'exploitation (W7) et indice de menace (W14), de la même façon.

/**
 * 1.3.1 (W7) : exploitation avérée d'une ligne vuln_intel « vi » : catalogue KEV
 * de la CISA, KEV consolidé de l'ENISA (EUVD) ou décision SSVC « active ».
 * 1.3.3 (W5) : une alerte CERT-FR, ouverte ou close, compte aussi (elle n'est
 * émise que pour une exploitation constatée) : priorité, maturité 3, alerte W13.
 */
export const EXPLOITED_SQL = `(vi.kev OR COALESCE((vi.euvd->>'euvd_exploited')::boolean, false) OR vi.cvelist->>'ssvc_exploitation' = 'active'
      OR vi.certfr->>'alert' IS NOT NULL)`

/**
 * Clés d'import des sources d'exploits (W7) : sans aucune importée, l'absence
 * d'exploit connu ne veut rien dire (G15). Même nommage que watchSettingKey.
 */
export const EXPLOIT_SOURCE_KEYS = ['intel.import_exploitdb', 'intel.import_metasploit_meta', 'intel.import_nuclei_cves'] as const

/** Vrai si au moins une source d'exploits a été importée (sous-requête évaluée une fois). */
export const EXPLOIT_SOURCES_SQL = `EXISTS (SELECT 1 FROM appliance_settings s
      WHERE s.key IN (${EXPLOIT_SOURCE_KEYS.map(k => `'${k}'`).join(', ')}) AND COALESCE(s.value->>'imported_at', '') <> '')`

/**
 * W7 : maturité d'exploitation de « vi », de 0 (aucune connue) à 3 (exploitée) ;
 * 2 : module Metasploit d'exploitation ou modèle Nuclei ; 1 : exploit public
 * (Exploit-DB), module d'audit Metasploit ou SSVC « poc ». Même échelle que
 * shared/threat.ts. Inconnue (NULL) pour une CVE rejetée, et sans preuve
 * tant qu'aucune source d'exploits n'est importée : jamais 0 par défaut.
 */
export const MATURITY_SQL = `CASE
      WHEN vi.cvelist->>'state' = 'rejected' THEN NULL
      WHEN ${EXPLOITED_SQL} THEN 3
      WHEN COALESCE((vi.metasploit->>'msf_exploit')::int, 0) > 0 OR COALESCE((vi.nuclei->>'nuclei')::int, 0) > 0 THEN 2
      WHEN COALESCE((vi.exploitdb->>'edb')::int, 0) > 0 OR COALESCE((vi.metasploit->>'msf_other')::int, 0) > 0
        OR vi.cvelist->>'ssvc_exploitation' = 'poc' THEN 1
      WHEN ${EXPLOIT_SOURCES_SQL} THEN 0
      ELSE NULL END`

/**
 * Jointure latérale qui expose intel.epss, intel.epss_percentile, intel.kev
 * (jamais nul) et intel.kev_added pour la ligne `alias` de findings. Chaque
 * identifiant est cherché par la clé primaire (aucun parcours de la table).
 */
export function intelJoin(alias = 'f'): string {
  return `LEFT JOIN LATERAL (
    SELECT max(vi.epss) AS epss, max(vi.epss_percentile) AS epss_percentile,
           COALESCE(bool_or(vi.kev), false) AS kev, to_char(min(vi.kev_added), 'YYYY-MM-DD') AS kev_added,
           max(${MATURITY_SQL}) AS maturity,
           COALESCE(bool_or(${EXPLOITED_SQL}), false) AS exploited,
           COALESCE(bool_or(vi.cvelist->>'ssvc_automatable' = 'yes'), false) AS automatable,
           COALESCE(bool_or(vi.cvelist->>'ssvc_impact' = 'total'), false) AS total_impact
      FROM vuln_intel vi
     WHERE vi.vuln_id = ANY (ARRAY(SELECT upper(v) FROM unnest(${alias}.vuln_ids) AS v))
  ) intel ON true`
}

/** Points de maturité, SSVC automatisable et impact total (0–60), sans EPSS ni chemin critique. */
export function exploitPointsSql(intel = 'intel'): string {
  return `(CASE COALESCE(${intel}.maturity, 0) WHEN 3 THEN 45 WHEN 2 THEN 30 WHEN 1 THEN 15 ELSE 0 END
    + CASE WHEN ${intel}.automatable THEN 10 ELSE 0 END + CASE WHEN ${intel}.total_impact THEN 5 ELSE 0 END)`
}

/**
 * W14 : indice de menace 0–100 (shared/threat.ts), null si aucune source ne
 * connaît la vulnérabilité. criticality : expression du score P1 (0–3) ou NULL.
 */
export function threatSql(intel = 'intel', criticality = 'NULL'): string {
  return `CASE WHEN ${intel}.maturity IS NULL AND ${intel}.epss IS NULL THEN NULL ELSE LEAST(100, ${exploitPointsSql(intel)}
    + round(COALESCE(round(${intel}.epss::numeric, 6), 0) * 30)::int + COALESCE(${criticality}, 0) * 5) END`
}

/** Colonnes publiées dans l'API des résultats. */
// real (migration 009) arrondi à 6 décimales : 0.01 reste 0.01 une fois converti en float8.
export const INTEL_COLUMNS = `round(intel.epss::numeric, 6)::float8 AS epss, round(intel.epss_percentile::numeric, 6)::float8 AS epss_percentile,
  intel.kev AS kev, intel.kev_added AS kev_added, intel.maturity AS maturity, intel.exploited AS exploited`
