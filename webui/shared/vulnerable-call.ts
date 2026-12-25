// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.8 (Q5) : la fonction vulnérable d'une CVE est-elle appelée par le code du
// projet ? « called » : appel relevé ; « imported » : composant importé, aucun
// appel direct relevé ; « not-imported » : jamais importé, donc présent par une
// autre dépendance ; « unknown » : rien à conclure. Aucun état ne dit « sans
// risque » : une autre dépendance peut appeler la fonction.

export const CALL_STATES = ['called', 'imported', 'not-imported', 'unknown'] as const
export type CallState = (typeof CALL_STATES)[number]

/** Liste tenue par la base d'avis (Go, RustSec), ou noms relevés dans le texte de l'avis (moins fiable). */
export const CALL_SOURCES = ['advisory', 'text'] as const
export type CallSource = (typeof CALL_SOURCES)[number]

/**
 * no-list : l'avis ne nomme aucune fonction ; no-index : code non indexé ;
 * language : aucun fichier du langage ; incomplete : fichiers non lus ;
 * methods : l'avis vise aussi des méthodes d'objet, qu'une lecture sans
 * exécution ne relie pas à leur type ; text : noms tirés du texte, aucun appel ;
 * bulk : import en bloc ou sous un nom inconnu, ses appels ne se voient pas ;
 * ambiguous : fonction de même nom appelée dans un autre module du composant ;
 * no-import : aucun import relevé, mais le composant peut porter un autre nom ;
 * package (state « called ») : l'avis vise tout le paquet, qui est importé.
 */
export const CALL_NOTES = ['no-list', 'no-index', 'language', 'incomplete', 'methods', 'text', 'bulk', 'ambiguous', 'no-import', 'package'] as const
export type CallNote = (typeof CALL_NOTES)[number]

export interface CallLocation { path: string, line: number, symbol: string }

export interface VulnerableCall {
  state: CallState
  source: CallSource | null
  note: CallNote | null
  /** Fonctions nommées par l'avis, celles qui sont appelées d'abord ; « * » : tout le paquet importable. */
  functions: string[]
  locations: CallLocation[]
  /** Tous les appels relevés sont dans des fichiers de test. */
  tests_only: boolean
}
