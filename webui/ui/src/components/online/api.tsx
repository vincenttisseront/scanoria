// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T5 (1.6.16) : opérations de l'API testées à partir de sa description. Une
// opération écartée, refusée ou jamais appelée le dit, sans passer pour saine.

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { HStack } from '@astryxdesign/core/HStack'
import { Link } from '@astryxdesign/core/Link'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { API_STATES, type ApiOperation, type ApiReport } from '#shared/online-api'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { Panel } from '../Panel'

export type ApiView = ApiReport & { scan_id: string, scan_number: number, at: string }

function Operation({ op }: { op: ApiOperation }) {
  const { t } = useI18n()
  return (
    <VStack as="li" gap={0.5}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Badge variant={op.failures.length ? 'warning' : op.state === 'tested' ? 'success' : 'neutral'} label={t(op.failures.length ? 'online.apiDefect' : `online.apiStates.${op.state}`)} />
        <Text type="code" wordBreak="break-all">{`${op.method} ${op.path}`}</Text>
      </HStack>
      {op.failures.map(f => <Text key={f} type="supporting" color="secondary">{t(`online.apiFailures.${f}`)}</Text>)}
    </VStack>
  )
}

/** Ce qui n'a pas été testé, et pourquoi : une phrase par raison présente. */
function Untested({ data }: { data: ApiView }) {
  const { tn } = useI18n()
  const why = API_STATES.filter(s => s !== 'tested' && data.states[s] > 0)
  if (!why.length) return null
  return (
    <VStack as="ul" gap={1} data-testid="api-untested">
      {why.map(s => <li key={s}><Text type="supporting" color="secondary">{tn(`online.apiWhy.${s}`, data.states[s])}</Text></li>)}
    </VStack>
  )
}

function Report({ data }: { data: ApiView }) {
  const { t, tn } = useI18n()
  const fmt = useFormat()
  const [all, setAll] = useState(false)
  const failing = data.items.filter(o => o.failures.length)
  const rest = data.items.length - failing.length
  const hidden = data.total - data.items.length
  const shown = all ? data.items : failing
  return (
    <>
      {!data.source && <Text as="p" display="block">{t('online.apiNoSource')}</Text>}
      {data.source && (
        <Text as="p" display="block" color="secondary" wordBreak="break-word">
          {t(`online.apiSource.${data.source.kind}`, { path: data.source.path })}
          {' '}
          {data.served !== true && t(data.served === null ? 'online.apiUnchecked' : 'online.apiNotServed')}
        </Text>
      )}
      {data.source && data.served !== false && (
        <>
          <Text as="p" display="block">
            {[
              tn('online.apiTested', data.states.tested, { total: data.total }),
              failing.length ? tn('online.apiFailing', failing.length) : data.states.tested ? t('online.apiNoFailure') : '',
            ].filter(Boolean).join(' ')}
          </Text>
          <Text as="p" display="block" color="secondary">{t(`online.apiModes.${data.mode}`)}</Text>
          <Untested data={data} />
        </>
      )}
      {shown.length > 0 && data.served !== false && (
        <VStack as="ul" gap={3} data-testid="api-operations">{shown.map(o => <Operation key={`${o.method} ${o.path}`} op={o} />)}</VStack>
      )}
      {all && hidden > 0 && <Text type="supporting" color="secondary">{tn('online.apiMore', hidden)}</Text>}
      {rest > 0 && data.served !== false && (
        <HStack><Button size="sm" variant="secondary" label={all ? t('online.apiFewer') : tn('online.apiAll', rest)} onClick={() => setAll(!all)} /></HStack>
      )}
      {data.graphql && (
        <VStack gap={2} data-testid="api-graphql">
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Text weight="medium">GraphQL</Text>
            <Text type="code" wordBreak="break-all">{data.graphql.path}</Text>
            <Badge variant={data.graphql.introspection ? 'warning' : 'neutral'} label={t(data.graphql.introspection ? 'online.apiIntrospection' : 'online.apiIntrospectionClosed')} />
          </HStack>
          {!data.graphql.tested && <Text type="supporting" color="secondary">{t(data.mode === 'full' ? 'online.apiGraphqlFailed' : 'online.apiGraphqlUntested')}</Text>}
        </VStack>
      )}
      <Text type="supporting" color="secondary">
        <Link href={`/scans/${encodeURIComponent(data.scan_id)}`}>{t('online.scan', { number: data.scan_number })}</Link>
        {`, ${fmt.date(data.at)}`}
      </Text>
    </>
  )
}

export function ApiPanel({ data, ready }: { data: ApiView | null, ready: boolean }) {
  const { t } = useI18n()
  return (
    <Panel title={t('online.apiTitle')} help={t('online.apiHelp')} testId="api">
      {data && <Report data={data} />}
      {!data && ready && <Text as="p" display="block" color="secondary">{t('online.apiWaiting')}</Text>}
      {!ready && (
        <Text as="p" display="block" color="secondary">
          {t(data ? 'online.apiStopped' : 'online.apiInstall')}
          {' '}
          <Link href="/catalog">{t('online.routesCatalog')}</Link>
        </Text>
      )}
    </Panel>
  )
}
