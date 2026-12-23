// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// État de l'appliance, en fin de tableau de bord, lu dans l'état publié par le
// service root : identité, version et mise à jour, certificat et pare-feu ;
// services et disques ; tests de fumée (lancement réservé aux
// administrateurs, par une demande au service root, avec indicateur d'attente).

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { Grid } from '@astryxdesign/core/Grid'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { Link } from '@astryxdesign/core/Link'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { ProgressBar } from '@astryxdesign/core/ProgressBar'
import { StatusDot } from '@astryxdesign/core/StatusDot'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { Stethoscope } from 'lucide-react'
import type { ApplianceState } from '../../lib/appliance-state'
import { useFormat } from '../../lib/format'
import { useHelperRequest } from '../../lib/helper-request'
import { useI18n } from '../../lib/i18n'
import { useSession } from '../../lib/session'
import { ApplianceDiagnosis } from '../ApplianceDiagnosis'
import { Panel } from '../Panel'
import { RequestProgress } from '../RequestProgress'

type Dot = 'success' | 'warning' | 'error' | 'neutral'

export function statusDot(status: string | undefined): Dot {
  if (status === 'active' || status === 'pass') return 'success'
  if (status === 'warn' || status === 'activating' || status === 'deactivating') return 'warning'
  if (status === 'failed' || status === 'fail') return 'error'
  return 'neutral'
}

/** Jours avant l'expiration du certificat ; null sans date. */
export function tlsDaysLeft(notAfter: string | null | undefined, now = Date.now()): number | null {
  if (!notAfter) return null
  const end = Date.parse(notAfter)
  return Number.isNaN(end) ? null : Math.floor((end - now) / 86_400_000)
}

/** Part libre d'un disque : sous 10 % critique, sous 20 % à surveiller (mêmes seuils que la santé globale). */
export function diskTone(d: { size_mb: number, avail_mb: number }): 'accent' | 'warning' | 'error' {
  const free = d.size_mb ? d.avail_mb / d.size_mb : 1
  if (free < 0.1) return 'error'
  return free < 0.2 ? 'warning' : 'accent'
}

export function ApplianceSection({ state, hasSelftestDiagnosis, onSelftestDone }: {
  state: ApplianceState
  hasSelftestDiagnosis: boolean
  onSelftestDone: () => Promise<void>
}) {
  const { t, te, locale } = useI18n()
  const fmt = useFormat()
  const session = useSession()
  const selftest = useHelperRequest()
  const [quick, setQuick] = useState(true)

  const statusLabel = (s: string | undefined) => (s && te(`status.${s}`) ? t(`status.${s}`) : t('status.unknown'))
  // Les états sont écrits en minuscules (suite d'une phrase) ; seul, l'état des tests de fumée prend une majuscule.
  const capitalize = (text: string) => text.charAt(0).toLocaleUpperCase(locale) + text.slice(1)
  const services = Object.entries(state.services ?? {}).sort(([a], [b]) => a.localeCompare(b))
  const disks = state.disks ?? []
  const days = tlsDaysLeft(state.tls.not_after)
  const tlsBadge = days === null ? 'neutral' : days < 0 ? 'error' : days <= 14 ? 'warning' : 'success'
  const update = state.update
  const a = state.appliance

  async function runSelftest() {
    await selftest.run('/api/system/selftest', { quick })
    await onSelftestDone()
  }

  return (
    <VStack gap={3} data-testid="dashboard-appliance">
      {state.helper?.busy && state.helper.current && (
        <Banner
          status="info"
          collapsible={false}
          title={t('dashboard.helperBusy', { type: state.helper.current.type })}
          description={te(`steps.${state.helper.current.step}`) ? t(`steps.${state.helper.current.step}`) : state.helper.current.step}
          data-testid="helper-busy"
        />
      )}
      <Grid columns={{ minWidth: 300, max: 3 }} gap={4} align="stretch">
        <Panel title={t('dashboard.appliance')} testId="appliance-identity">
          <MetadataList>
            <MetadataListItem label={t('dashboard.fqdn')}><Text type="code">{a.fqdn ?? '—'}</Text></MetadataListItem>
            <MetadataListItem label={t('dashboard.version')}>
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Text>{a.version}</Text>
                {update?.available && update.latest_version
                  ? <Link href="/updates" data-testid="update-available">{t('dashboard.updateAvailable', { version: update.latest_version })}</Link>
                  : <Text color="secondary">{t('dashboard.upToDate')}</Text>}
              </HStack>
              <VStack gap={0} data-testid="update-check">
                {a.previous_version && (
                  <Text type="supporting" color="secondary">{t('dashboard.previousVersion', { version: a.previous_version })}</Text>
                )}
                <Text type="supporting" color="secondary">
                  {update?.last_check_at ? t('updates.lastCheck', { date: fmt.date(update.last_check_at) }) : t('updates.neverChecked')}
                </Text>
              </VStack>
            </MetadataListItem>
            {typeof a.cpu_count === 'number' && typeof a.memory_mb === 'number' && (
              <MetadataListItem label={t('dashboard.resources')}>
                <Text>{t('dashboard.cpuMemory', { cpu: a.cpu_count, memory: a.memory_mb })}</Text>
              </MetadataListItem>
            )}
            <MetadataListItem label={t('dashboard.tls')}>
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Badge variant={tlsBadge} label={t(`tls.modes.${state.tls.mode}`)} />
                {state.tls.not_after && <Link href="/system/tls" color="primary">{t('dashboard.tlsExpires', { date: fmt.date(state.tls.not_after) })}</Link>}
              </HStack>
            </MetadataListItem>
            <MetadataListItem label={t('dashboard.firewall')}>
              <HStack gap={1.5} vAlign="center">
                <StatusDot variant={state.firewall.loaded ? 'success' : 'error'} label={state.firewall.loaded ? t('dashboard.firewallLoaded') : t('dashboard.firewallNotLoaded')} />
                <Text>{state.firewall.loaded ? t('dashboard.firewallLoaded') : t('dashboard.firewallNotLoaded')}</Text>
              </HStack>
            </MetadataListItem>
          </MetadataList>
        </Panel>

        <Panel title={t('dashboard.servicesAndDisks')} testId="appliance-services">
          <VStack as="ul" gap={1.5}>
            {services.map(([name, status]) => (
              <HStack key={name} as="li" gap={2} vAlign="center" hAlign="between" data-testid={`service-${name}`}>
                <HStack gap={2} vAlign="center">
                  <StatusDot variant={statusDot(status)} label={statusLabel(status)} />
                  <Text type="code">{name.replace(/\.service$/, '')}</Text>
                </HStack>
                <Text type="supporting" color="secondary">{statusLabel(status)}</Text>
              </HStack>
            ))}
          </VStack>
          {disks.map(d => (
            <ProgressBar
              key={d.mount}
              label={t('dashboard.diskLabel', { mount: d.mount, avail: fmt.gb(d.avail_mb), size: fmt.gb(d.size_mb) })}
              value={d.size_mb ? Math.round((100 * (d.size_mb - d.avail_mb)) / d.size_mb) : 0}
              variant={diskTone(d)}
            />
          ))}
        </Panel>

        <Panel title={t('dashboard.selftest')} testId="appliance-selftest">
          {state.selftest
            ? (
                <VStack gap={1}>
                  <HStack gap={2} vAlign="center">
                    <StatusDot variant={statusDot(state.selftest.status)} label={statusLabel(state.selftest.status)} />
                    <Text weight="medium">{capitalize(statusLabel(state.selftest.status))}</Text>
                  </HStack>
                  <Text type="supporting" color="secondary">{t('dashboard.selftestLast', { date: fmt.date(state.selftest.finished_at) })}</Text>
                </VStack>
              )
            : <Text as="p" display="block" color="secondary">{t('dashboard.selftestNever')}</Text>}
          {session.can('admin') && (
            <HStack gap={3} vAlign="center" wrap="wrap">
              <Button
                label={t('dashboard.runSelftest')}
                icon={<Icon icon={Stethoscope} />}
                isLoading={selftest.running}
                onClick={() => void runSelftest()}
              />
              <CheckboxInput label={t('dashboard.runQuick')} value={quick} onChange={setQuick} isDisabled={selftest.running} />
            </HStack>
          )}
          <RequestProgress active={selftest.running} label={selftest.label} />
          {!selftest.running && hasSelftestDiagnosis && <ApplianceDiagnosis subjectId="selftest:last" />}
        </Panel>
      </Grid>
      <Text type="supporting" color="secondary" data-testid="state-date">{t('state.generatedAt', { date: fmt.date(state.generated_at) })}</Text>
    </VStack>
  )
}
