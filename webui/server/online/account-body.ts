// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Corps des routes des comptes de test d'une application (T3 et T6).

import { z } from 'zod'
import { ACCOUNT_RIGHTS } from '#shared/online'

// eslint-disable-next-line no-control-regex
const line = (min: number, max: number) => z.string().min(min).max(max).regex(/^[^\u0000-\u001f\u007f]+$/)
export const accountBody = z.strictObject({
  username: line(1, 254),
  // Quatre caractères au moins : en dessous, rien ne pourrait le masquer dans un journal.
  password: line(4, 1024).optional(),
  login_path: z.string().max(512).regex(/^\/(?!\/)[!-~]*$/),
  marker: line(3, 120).refine(v => v.trim().length >= 3),
})
export const secondAccountBody = accountBody.extend({ rights: z.enum(ACCOUNT_RIGHTS) })
