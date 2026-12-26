// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T6 (1.6.15) : pages d'un compte de test demandées avec l'autre, et session du
// compte (cookies, durée, déconnexion). Une réponse qui ne permet pas de
// conclure est « à vérifier », jamais « bien protégée ».

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { HStack } from '@astryxdesign/core/HStack'
import { Link } from '@astryxdesign/core/Link'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { LONG_SESSION_DAYS, type PageState, type RolePage, type RolesReport } from '#shared/online-roles'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { Panel } from '../Panel'

export type RolesView = RolesReport & { scan_id: string, scan_number: number, at: string }

const VARIANT = { open: 'warning', public: 'info', different: 'neutral', unsure: 'neutral', closed: 'success' } as const satisfies Record<PageState, string>
const LOOK: readonly PageState[] = ['open', 'public', 'unsure']

function Page({ page, both }: { page: RolePage, both: boolean }) {
  const { t } = useI18n()
  return (
    <VStack as="li" gap={0.5} data-testid={`role-${page.state}`}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Badge variant={VARIANT[page.state]} label={t(`online.rolesStates.${page.state}`)} />
        <Text type="code" wordBreak="break-all">{page.path}</Text>
        {page.status !== null && <Text type="supporting" color="secondary">{t('online.routesStatus', { status: page.status })}</Text>}
      </HStack>
      <Text type="supporting" color="secondary">
        {[both ? t(`online.rolesOf.${page.of}`) : '', t(`online.rolesWhy.${page.state}`, { found: page.found, own: page.own })].filter(Boolean).join(' ')}
      </Text>
    </VStack>
  )
}

function Rights({ data }: { data: RolesView }) {
  const { t, tn } = useI18n()
  const [all, setAll] = useState(false)
  const open = data.items.filter(i => i.state === 'open').length
  const look = data.items.filter(i => LOOK.includes(i.state))
  const shown = all ? data.items : look
  const rest = data.items.length - look.length
  return (
    <VStack gap={3}>
      <Text weight="medium">{t('online.rolesRights')}</Text>
      <Text as="p" display="block">
        {data.compared ? (open ? tn('online.rolesOpen', open) : tn('online.rolesNoneOpen', data.compared)) : t('online.rolesNothing')}
      </Text>
      <Text as="p" display="block" color="secondary">
        {[
          tn('online.rolesPages', data.pages.first), data.shared ? tn('online.rolesShared', data.shared) : '',
          data.held === false ? t('online.rolesLost') : '', data.complete ? '' : t('online.rolesPartial'),
        ].filter(Boolean).join(' ')}
      </Text>
      {shown.length > 0 && <VStack as="ul" gap={3} data-testid="role-pages">{shown.map(p => <Page key={`${p.of} ${p.path}`} page={p} both={data.rights === 'same'} />)}</VStack>}
      {data.items_total > data.items.length && <Text type="supporting" color="secondary">{tn('online.rolesMore', data.items_total - data.items.length)}</Text>}
      {rest > 0 && <HStack><Button size="sm" variant="secondary" label={all ? t('online.rolesFewer') : tn('online.rolesAll', rest)} onClick={() => setAll(!all)} /></HStack>}
    </VStack>
  )
}

function Session({ data }: { data: RolesView }) {
  const { t, tn } = useI18n()
  const s = data.session
  const duration = (d: number | null) => d === null ? t('online.rolesDaysUnknown') : d < 1 ? t('online.rolesDaysShort') : tn('online.rolesDays', Math.round(d))
  const out = { 'closed': 'success', 'alive': 'warning', 'unknown': 'neutral', 'not-tested': 'neutral' } as const
  return (
    <VStack gap={3} data-testid="role-session">
      <Text weight="medium">{t('online.rolesSession')}</Text>
      {!s.checked && <Text as="p" display="block" color="secondary">{t('online.rolesSessionUnknown')}</Text>}
      {s.checked && (
        <VStack as="ul" gap={2}>
          {s.kind === 'token' && <li><Text>{t('online.rolesToken')}</Text></li>}
          {s.cookies.map(c => (
            <HStack as="li" key={c.name} gap={2} vAlign="center" wrap="wrap">
              <Text type="code" wordBreak="break-all">{c.name}</Text>
              <Badge variant={c.secure ? 'success' : 'warning'} label={t(c.secure ? 'online.rolesSecure' : 'online.rolesNotSecure')} />
              <Badge variant={c.http_only ? 'success' : 'warning'} label={t(c.http_only ? 'online.rolesHttpOnly' : 'online.rolesNotHttpOnly')} />
            </HStack>
          ))}
          <HStack as="li" gap={2} vAlign="center" wrap="wrap">
            <Text>{duration(s.days)}</Text>
            {s.days !== null && s.days > LONG_SESSION_DAYS && <Badge variant="warning" label={t('online.rolesLong')} />}
          </HStack>
        </VStack>
      )}
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Badge variant={out[data.signed_out]} label={t(`online.rolesOut.${data.signed_out}`)} />
        <Text type="supporting" color="secondary">{t(`online.rolesOutHelp.${data.signed_out}`)}</Text>
      </HStack>
    </VStack>
  )
}

export function RolesPanel({ roles, ready, hasAccount, hasSecond }: { roles: RolesView | null, ready: boolean, hasAccount: boolean, hasSecond: boolean }) {
  const { t } = useI18n()
  const fmt = useFormat()
  return (
    <Panel title={t('online.rolesTitle')} help={t('online.rolesHelp')} testId="roles">
      {roles?.second && <Rights data={roles} />}
      {roles && <Session data={roles} />}
      {!roles && ready && hasAccount && <Text as="p" display="block" color="secondary">{t('online.rolesWaiting')}</Text>}
      {!(hasAccount && hasSecond) && (
        <Text as="p" display="block" color="secondary">
          {t(hasAccount ? 'online.rolesNeedSecond' : 'online.rolesNeedAccount')}
          {' '}
          <Link href="?tab=settings">{t('online.rolesSettings')}</Link>
        </Text>
      )}
      {!ready && (
        <Text as="p" display="block" color="secondary">
          {t(roles ? 'online.rolesStopped' : 'online.rolesInstall')}
          {' '}
          <Link href="/catalog">{t('online.routesCatalog')}</Link>
        </Text>
      )}
      {roles && (
        <Text type="supporting" color="secondary">
          <Link href={`/scans/${encodeURIComponent(roles.scan_id)}`}>{t('online.scan', { number: roles.scan_number })}</Link>
          {`, ${fmt.date(roles.at)}`}
        </Text>
      )}
    </Panel>
  )
}
