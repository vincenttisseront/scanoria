// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I22 (0.10, chantier E) : méthodes HTTP de la cartographie, sans dépendance,
// partagées par la lecture du SARIF et la tâche IA (pas d'import circulaire).

export const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'ANY'] as const
