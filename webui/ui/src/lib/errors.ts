// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aide d'un code d'erreur (cause, action, commande, liens) : mêmes textes et
// mêmes références que useApi.errorHelp côté Vue (shared/error-help.ts).

import { useCallback } from 'react'
import { docLink, ERROR_HELP } from '#shared/error-help'
import { errorCode, errorStatus } from './api'
import { useI18n } from './i18n'

export interface ErrorHelp {
  key: string
  cause: string
  action: string
  command?: string
  doc?: string
  to?: string
}

export function useErrorHelp() {
  const { t, te } = useI18n()
  return useCallback((errOrCode: unknown): ErrorHelp | null => {
    const key = typeof errOrCode === 'string'
      ? errOrCode
      : errorCode(errOrCode) ?? (errorStatus(errOrCode) === undefined ? 'network' : 'generic')
    if (!te(`errorHelp.codes.${key}.cause`)) return null
    const ref = ERROR_HELP[key] ?? {}
    return {
      key,
      cause: t(`errorHelp.codes.${key}.cause`),
      action: t(`errorHelp.codes.${key}.action`),
      command: ref.command,
      doc: ref.doc ? docLink(ref.doc) : undefined,
      to: ref.to,
    }
  }, [t, te])
}
