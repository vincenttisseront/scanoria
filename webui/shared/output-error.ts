// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.12 : raison précise d'une sortie de module rejetée, en français ou en
// anglais (journal du module, couverture, page de l'analyse, rapport,
// diagnostic I15). Le texte vient de l'appliance ; l'échantillon, tiré de la
// sortie de l'outil, est déjà nettoyé et masqué (server/findings/parse.ts).

import { accessReasonText } from './online'

export interface OutputErrorFacts {
  code: string
  output?: string | null
  detail?: string | null
  sample?: string | null
}

export function outputErrorReason(e: OutputErrorFacts, locale: 'fr' | 'en' = 'en'): string {
  const fr = locale === 'fr'
  const kind = e.output === 'cyclonedx' ? 'CycloneDX' : e.output === 'sarif' ? 'SARIF' : null
  const out = kind ? (fr ? `sortie ${kind}` : `${kind} output`) : (fr ? 'sortie' : 'output')
  const n = e.detail && /^\d+$/.test(e.detail) ? e.detail : '?'
  const sample = e.sample ? (fr ? ` (premier : ${e.sample})` : ` (first: ${e.sample})`) : ''
  const paren = e.sample ? ` (${e.sample})` : ''
  switch (e.code) {
    case 'path-outside': return fr ? `${out} : ${n} résultat(s) désignent un fichier hors du dépôt analysé${sample}` : `${out}: ${n} result(s) point outside the analysed repository${sample}`
    case 'invalid-result': return fr ? `${out} : ${n} résultat(s) mal formé(s)${sample}` : `${out}: ${n} malformed result(s)${sample}`
    case 'invalid-document': {
      const doc = e.detail === 'cyclonedx' ? 'CycloneDX' : 'SARIF 2.1.0'
      return fr ? `${out} : document ${doc} non valide${paren}` : `${out}: not a valid ${doc} document${paren}`
    }
    case 'invalid-json': return fr ? `${out} : JSON non valide` : `${out}: not valid JSON`
    case 'output-too-large': return fr ? `${out} : fichier trop grand${e.detail ? ` (${e.detail} octets)` : ''}` : `${out}: file too large${e.detail ? ` (${e.detail} bytes)` : ''}`
    case 'output-path': return fr ? `${out} : chemin refusé (lien ou hors du répertoire de résultats)` : `${out}: path refused (link or outside the result directory)`
    case 'output-unreadable': return fr ? `${out} : fichier absent ou illisible` : `${out}: file missing or unreadable`
    case 'tool-error': return fr ? `${out} : l'outil déclare ${n} exécution(s) en échec (executionSuccessful = false)` : `${out}: the tool declared ${n} failed run(s) (executionSuccessful = false)`
    // 1.6.0 (T1) : application en ligne non atteinte ; la raison vient d'une liste fermée (#shared/online).
    case 'target-blocked': return `${fr ? 'application non testée' : 'application not tested'}${fr ? ' : ' : ': '}${accessReasonText(e.detail, locale)}`
    case 'target-degraded': return `${fr ? 'test arrêté pour ne pas gêner l\'application' : 'test stopped so as not to disturb the application'}${fr ? ' : ' : ': '}${accessReasonText(e.detail, locale)}`
    case 'target-login-failed': return `${fr ? 'application non testée, compte de test non connecté' : 'application not tested, test account not logged in'}${fr ? ' : ' : ': '}${accessReasonText(e.detail, locale)}`
    case 'target-unreachable': return fr ? 'application injoignable : aucune réponse avant le test' : 'application unreachable: no response before the test'
    case 'truncated': return fr ? `${out} : tronquée${e.detail ? ` (${e.detail})` : ''}` : `${out}: truncated${e.detail ? ` (${e.detail})` : ''}`
    default: return `${out}: ${e.code.slice(0, 64)}`
  }
}
