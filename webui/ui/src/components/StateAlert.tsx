// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Alertes de l'état publié par le service root : état absent, illisible ou
// périmé, et alerte permanente après l'échec d'un retour arrière de mise à jour.

import { Banner } from '@astryxdesign/core/Banner'
import type { StateResponse } from '../lib/appliance-state'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { ErrorAlert } from './ErrorAlert'

export function StateAlert({ data, failed }: { data: StateResponse | null, failed?: boolean }) {
  const { t } = useI18n()
  const fmt = useFormat()
  const alert = data?.state?.update?.alert ?? null
  let description = ''
  if (data && !data.available) {
    if (data.reason === 'stale') description = t('state.stale', { age: data.age_seconds ?? '?' })
    else if (data.reason === 'invalid') description = t('state.invalid')
    else description = t('state.missing')
  }
  return (
    <>
      {failed && <ErrorAlert code="network" title={t('state.loadFailed')} />}
      {data && !data.available && <ErrorAlert code="E_STATE_UNAVAILABLE" status="warning" title={t('state.unavailable')} detail={description} />}
      {alert && (
        <Banner
          status="error"
          collapsible={false}
          title={t('state.updateAlert')}
          description={t('state.updateAlertDetail', { date: fmt.date(alert.at), version: alert.version ?? '?', message: alert.message })}
        />
      )}
    </>
  )
}
