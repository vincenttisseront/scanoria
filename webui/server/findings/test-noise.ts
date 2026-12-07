// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.26 : bruit des tests en SQL. Un résultat « de test » est celui que le gate
// déclasse (declassableInTests, #shared/test-paths) : analyse de code (SAST,
// IaC, CI, qualité, lint) de gravité moyenne ou moins dans un fichier de tests,
// jamais un secret, une dépendance ni un paquet malveillant. Il est masqué par
// défaut de la liste, des exports et des compteurs, sauf pour un projet dont le
// gate compte les tests (count_test_paths) : même règle que le verdict.
// Mêmes motifs que isTestPath : les expressions JavaScript sont aussi des
// expressions régulières avancées de PostgreSQL (aucune assertion arrière).

import { DECLASSABLE_CATEGORIES, DECLASSABLE_TEST_SEVERITIES, TEST_DIR_RE, TEST_FILE_RE } from '#shared/test-paths'

export type TestsFilter = 'hide' | 'show' | 'only'

const lit = (s: string) => `'${s.replace(/'/g, '\'\'')}'`
const arr = (xs: readonly string[]) => `ARRAY[${xs.map(lit).join(', ')}]::text[]`

/** Chemin de tests, à la manière de isTestPath (séparateurs Windows et « ./ » tolérés). */
export function testPathSql(path: string): string {
  const p = `regexp_replace(replace(${path}, '\\', '/'), '^(\\./)+', '')`
  return `(${path} IS NOT NULL AND (${p} ~* ${lit(TEST_DIR_RE.source)} OR ${p} ~ ${lit(TEST_FILE_RE.source)}))`
}

/** Le gate du projet compte-t-il les tests ? (règle absente = non, défaut de la 1.1.11). */
export function projectCountsTestsSql(projectAlias = 'p'): string {
  return `COALESCE((SELECT (g.rules->>'count_test_paths')::boolean FROM gates g WHERE g.id = ${projectAlias}.gate_id), false)`
}

/** Résultat masqué comme bruit de tests (f = findings, p = projects). */
export function testNoiseSql(f = 'f', p = 'p'): string {
  return `(${testPathSql(`${f}.path`)} AND ${f}.category = ANY(${arr(DECLASSABLE_CATEGORIES)})
    AND ${f}.severity = ANY(${arr(DECLASSABLE_TEST_SEVERITIES)}) AND NULLIF(${f}.secret_type, '') IS NULL AND NOT ${f}.malicious
    AND NOT ${projectCountsTestsSql(p)})`
}

/** Clause de filtre ; « hide » est le défaut. */
export function testsClause(mode: TestsFilter | undefined, f = 'f', p = 'p'): string | null {
  if (mode === 'show') return null
  return mode === 'only' ? testNoiseSql(f, p) : `NOT ${testNoiseSql(f, p)}`
}
