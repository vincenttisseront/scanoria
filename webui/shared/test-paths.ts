// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.11 : chemins de tests. Les résultats d'analyse de code (SAST, IaC,
// qualité) de gravité moyenne ou moins trouvés dans les tests sont déclassés par défaut : ils restent
// visibles dans la console et le rapport (« N résultats déclassés car dans les
// tests »), mais ne comptent pas dans le verdict. La règle du gate
// count_test_paths les y remet (réglage par projet, réversible).
// 1.1.26 : ces mêmes résultats sont aussi masqués par défaut de la liste des
// résultats, des exports et des compteurs (« N résultats de tests masqués »,
// affichables d'un clic) ; un projet dont le gate compte les tests les voit.
// Ne sont jamais déclassés : les secrets des modules de secrets (un vrai secret
// dans un test reste un vrai secret), les dépendances vulnérables et les
// paquets malveillants.

/** Dossiers de tests usuels, à n'importe quelle profondeur. */
export const TEST_DIR_RE = /(?:^|\/)(?:tests?|__tests__|__mocks__|testdata|test-data|test_data|testing\/fixtures)\//i

/** Fichiers de tests usuels (Python, Go, Ruby, Elixir, JS/TS, Java/Kotlin/C#/Scala). */
export const TEST_FILE_RE = /(?:^|\/)(?:test_[^/]*\.py|[^/]*_test\.(?:py|go|rb|exs?)|conftest\.py|[^/]*\.(?:test|spec)\.[cm]?[jt]sx?|[^/]*Tests?\.(?:java|kt|cs|scala))$/

/** Libellé court des motifs, affiché dans la console et le rapport. */
export const TEST_PATH_PATTERNS = ['tests/', 'test/', '__tests__/', 'testdata/', 'test_*.py', '*_test.py|go', '*.test.js|ts', '*.spec.js|ts', '*Test.java']

/** Le chemin (relatif au dépôt) désigne-t-il un fichier de tests ? */
export function isTestPath(path: string | null | undefined): boolean {
  if (!path) return false
  const p = path.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
  return TEST_DIR_RE.test(p) || TEST_FILE_RE.test(p)
}

/** Catégories de résultats que le déclassement des tests peut écarter du verdict. */
export const DECLASSABLE_CATEGORIES = ['sast', 'ci', 'iac', 'quality', 'lint'] as const
const DECLASSABLE = new Set<string>(DECLASSABLE_CATEGORIES)

/**
 * Gravités déclassables : un résultat critique ou élevé compte toujours, même
 * dans un test (le chemin est choisi par l'auteur d'une PR : il ne suffit jamais
 * à faire passer un problème grave).
 */
export const DECLASSABLE_TEST_SEVERITIES = ['medium', 'low', 'info'] as const
const DECLASSABLE_SEVERITIES = new Set<string>(DECLASSABLE_TEST_SEVERITIES)

/** Résultat déclassable : analyse de code de gravité moyenne ou moins dans un test, jamais un secret, une dépendance ou un paquet malveillant. */
export function declassableInTests(f: { category: string, severity: string, path: string | null, malicious?: boolean, secret_type?: string | null }): boolean {
  return !f.malicious && !f.secret_type && DECLASSABLE.has(f.category) && DECLASSABLE_SEVERITIES.has(f.severity) && isTestPath(f.path)
}
