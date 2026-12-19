// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Glossaire intégré (partagé par les consoles Vue et React) : termes expliqués par une info-bulle là où ils
// apparaissent (composant GlossaryTerm) et réunis sur la page Glossaire.
// Textes dans i18n : glossary.terms.<id>.term / short / long.

export const GLOSSARY_TERMS = [
  'qualityGate', 'verdict', 'inconclusive', 'profile', 'module', 'feed', 'category',
  'sast', 'sca', 'secrets', 'iac', 'container', 'dast', 'sbom', 'sarif', 'cyclonedx',
  'cve', 'cwe', 'osv', 'epss', 'kev', 'malicious', 'quarantine', 'vex',
  'triage', 'falsePositive', 'exception', 'fingerprint', 'correlation', 'coverage',
  'newCode', 'releaseGate', 'aiResult',
] as const

export type GlossaryTermId = typeof GLOSSARY_TERMS[number]
