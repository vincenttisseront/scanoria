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

import type { Queryable } from '../utils/db'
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

/**
 * 1.1.31 : résultat de tests fermé par l'appliance (faux positif, marqué
 * auto_closed). Il reste consultable avec le bruit des tests (tests=show|only),
 * quel que soit le filtre de statut « ouvert ».
 */
export function autoClosedTestSql(f = 'f'): string {
  return `(${f}.auto_closed = 'tests' AND ${f}.status = 'false-positive' AND ${f}.status_by IS NULL)`
}

/**
 * 1.1.31 : ferme le bruit des tests encore ouvert et rouvre ce qui n'en est
 * plus (gravité relevée, gate qui compte désormais les tests). Ne touche qu'un
 * résultat « nouveau » qu'aucune personne n'a trié (status_by vide) : un
 * résultat confirmé, accepté ou rouvert à la main garde la décision humaine.
 * Jamais un secret ni un paquet malveillant (testNoiseSql les exclut).
 * Idempotent ; projectId absent = tous les projets (rattrapage, tâche horaire).
 */
export async function closeTestNoise(db: Queryable, projectId?: string): Promise<{ closed: number, reopened: number }> {
  const scope = projectId ? 'AND f.project_id = $1' : ''
  const params = projectId ? [projectId] : []
  const closed = await db.query(
    `UPDATE findings f SET status = 'false-positive', auto_closed = 'tests', status_reason = NULL, status_until = NULL,
            status_by = NULL, status_at = now(), updated_at = now()
       FROM projects p
      WHERE p.id = f.project_id ${scope} AND f.status = 'new' AND f.status_by IS NULL AND f.triage_rule_id IS NULL
        -- jamais un résultat qui porte encore le motif d'une décision (exception échue…)
        AND f.status_reason IS NULL
        AND ${testNoiseSql('f', 'p')}`,
    params,
  )
  const reopened = await db.query(
    `UPDATE findings f SET status = 'new', auto_closed = NULL, status_reason = NULL, status_by = NULL, status_at = now(), updated_at = now()
       FROM projects p
      WHERE p.id = f.project_id ${scope} AND ${autoClosedTestSql('f')}
        AND NOT ${testNoiseSql('f', 'p')}`,
    params,
  )
  return { closed: closed.rowCount ?? 0, reopened: reopened.rowCount ?? 0 }
}
