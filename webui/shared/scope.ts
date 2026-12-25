// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.4 (Q4) : portée d'un résultat. « production » : livré ; « development » :
// ne sert qu'au développement ; « not-shipped » : fichier qu'aucune image du
// dépôt ne copie. Sans conclusion (null), le résultat est traité comme livré.

export const FINDING_SCOPES = ['production', 'development', 'not-shipped'] as const
export type FindingScope = (typeof FINDING_SCOPES)[number]

/**
 * D'où vient la conclusion : verrou (lock), fichier de dépendances de
 * développement ou de test (dev-file, test-file), image qui installe aussi les
 * dépendances de développement (image-dev), copie dans une image (image-copy)
 * ou absence de copie (image-none).
 */
export const SCOPE_REASONS = ['lock', 'dev-file', 'test-file', 'image-dev', 'image-copy', 'image-none'] as const
export type ScopeReason = (typeof SCOPE_REASONS)[number]

export interface ScopeInfo { scope: FindingScope, reason: ScopeReason, file: string }

/** Filtre de la liste ; « unknown » : aucune conclusion. */
export const SCOPE_FILTERS = [...FINDING_SCOPES, 'unknown'] as const
export type ScopeFilter = (typeof SCOPE_FILTERS)[number]
