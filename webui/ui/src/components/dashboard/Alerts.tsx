// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Alertes du tableau de bord, en une carte d'une ligne par alerte, affichée
// seulement quand il y a quelque chose à signaler ; une lecture qui échoue
// n'affiche rien de plus et garde ce qui était déjà affiché.
// - Projets nouvellement touchés par une re-corrélation (F3) : la liste
//   expire côté serveur (48 h, 7 jours pour un paquet malveillant).
// - Vigilance (F19, G14) : module de l'appliance vulnérable avec mise à jour
//   disponible, canaris en échec.
// - Sauvegardes (administrateurs) : échec, clé non confirmée, aucune
//   destination, sauvegarde trop ancienne, jamais restaurée à l'essai.

import { Fragment, useCallback, useEffect, useImperativeHandle, useState, type Ref } from 'react'
import { Card } from '@astryxdesign/core/Card'
import { Icon } from '@astryxdesign/core/Icon'
import { InfoTip } from '@astryxdesign/core/InfoTip'
import { Item } from '@astryxdesign/core/Item'
import { Link } from '@astryxdesign/core/Link'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { Bird, ChevronRight, HardDriveDownload, Radar, ShieldAlert } from 'lucide-react'
import { RESTORE_TEST_DAYS, type BackupHealth } from '#shared/backups'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { useSession } from '../../lib/session'

interface Exposure {
  project: { id: string, slug: string, name: string }
  at: string
  scan_id: string | null
  count: number
  malicious: number
  kev: number
  critical: number
  high: number
}
interface Vigilance {
  alerts: { subject: string, update_available: string, critical: number, high: number, total: number }[]
  canaries: { failing: string[] }
}

const MAX_EXPOSURES = 8
const subjectName = (subject: string) => (subject.startsWith('module:') ? subject.slice('module:'.length) : subject)

export interface AlertsHandle { reload: () => Promise<void> }

export function DashboardAlerts({ ref }: { ref?: Ref<AlertsHandle> }) {
  const { t, tn } = useI18n()
  const fmt = useFormat()
  const { api, can } = useSession()
  const isAdmin = can('admin')
  const [exposures, setExposures] = useState<Exposure[]>([])
  const [vigilance, setVigilance] = useState<Vigilance | null>(null)
  const [backup, setBackup] = useState<BackupHealth | null>(null)

  const reload = useCallback(async () => {
    // undefined : lecture en échec, la dernière valeur lue reste affichée.
    const [e, v, b] = await Promise.all([
      api<{ items: Exposure[] }>('/api/components/exposures').then(r => r.items).catch(() => undefined),
      api<Vigilance>('/api/vigilance').catch(() => undefined),
      isAdmin ? api<{ health: BackupHealth }>('/api/backups').then(r => r.health).catch(() => undefined) : Promise.resolve(null),
    ])
    if (e !== undefined) setExposures(e)
    if (v !== undefined) setVigilance(v)
    if (b !== undefined) setBackup(b)
  }, [api, isAdmin])
  useEffect(() => {
    void reload()
  }, [reload])
  useImperativeHandle(ref, () => ({ reload }), [reload])

  const vulns = vigilance?.alerts ?? []
  const failing = vigilance?.canaries.failing ?? []
  const backupAlert = backup && backup.state !== 'ok' && backup.state !== 'external' ? backup : null
  if (!exposures.length && !vulns.length && !failing.length && !backupAlert) return null

  const exposureTone = exposures.some(i => i.malicious > 0) ? 'error' : 'warning'
  const vulnTone = vulns.some(a => a.critical > 0) ? 'error' : 'warning'
  const backupTone = backupAlert?.state === 'failed' ? 'error' : 'warning'

  // Une seule carte, une ligne par alerte : plusieurs bandeaux pleins, empilés, écrasaient le reste de la page.
  return (
    <Card padding={2} width="100%" data-testid="dashboard-alerts">
      <VStack as="ul" gap={0}>
        {exposures.length > 0 && (
          <Item
            as="li"
            align="first-line"
            startContent={<Icon icon={Radar} color={exposureTone} size="sm" />}
            label={tn('dashboard.alerts.exposures', exposures.length)}
            labelLines={3}
            description={(
              <VStack gap={0.5}>
                {exposures.slice(0, MAX_EXPOSURES).map(i => (
                  <Text key={i.project.id} as="div" display="block" type="supporting" color="secondary">
                    <Link href={i.scan_id ? `/scans/${i.scan_id}` : `/projects/${i.project.id}`} type="supporting">{i.project.name}</Link>
                    {' : '}
                    {[
                      i.malicious ? tn('dashboard.alerts.malicious', i.malicious) : '',
                      i.kev ? tn('dashboard.alerts.kev', i.kev) : '',
                      i.critical ? tn('dashboard.alerts.critical', i.critical) : '',
                      i.high ? tn('dashboard.alerts.high', i.high) : '',
                    ].filter(Boolean).join(', ')}
                    {` (${fmt.ago(i.at)})`}
                  </Text>
                ))}
                {exposures.length > MAX_EXPOSURES && (
                  <Text type="supporting" color="secondary">{tn('dashboard.trends.more', exposures.length - MAX_EXPOSURES)}</Text>
                )}
              </VStack>
            )}
            endContent={<InfoTip label={t('dashboard.alerts.about')} content={t('components.exposures.help')} />}
            data-testid="exposure-banner"
            data-tone={exposureTone}
          />
        )}
        {vulns.length > 0 && (
          <Item
            as="li"
            align="first-line"
            startContent={<Icon icon={ShieldAlert} color={vulnTone} size="sm" />}
            label={tn('dashboard.alerts.vulns', vulns.length)}
            labelLines={3}
            description={(
              <VStack gap={0.5}>
                {vulns.map(a => (
                  <Text key={a.subject} as="div" display="block" type="supporting" color="secondary">
                    <Link href={a.subject === 'console' ? '/updates' : `/catalog/${encodeURIComponent(subjectName(a.subject))}`} type="supporting">
                      {a.subject === 'console' ? t('vigilance.console') : subjectName(a.subject)}
                    </Link>
                    {' : '}
                    {t('vigilance.banner.vulnLine', { total: a.total, critical: a.critical, high: a.high, version: a.update_available })}
                  </Text>
                ))}
              </VStack>
            )}
            data-testid="vigilance-vuln-banner"
            data-tone={vulnTone}
          />
        )}
        {failing.length > 0 && (
          <Item
            as="li"
            align="first-line"
            startContent={<Icon icon={Bird} color="warning" size="sm" />}
            label={tn('dashboard.alerts.canaries', failing.length)}
            labelLines={3}
            description={(
              <Text as="div" display="block" type="supporting" color="secondary">
                {failing.map((id, i) => (
                  <Fragment key={id}>
                    <Link href={`/catalog/${encodeURIComponent(id)}`} type="supporting">{id}</Link>
                    {i < failing.length - 1 ? ', ' : ''}
                  </Fragment>
                ))}
                {'. '}
                {t('vigilance.banner.canaryHelp')}
              </Text>
            )}
            data-testid="vigilance-canary-banner"
          />
        )}
        {backupAlert && (
          <Item
            as="li"
            align="first-line"
            startContent={<Icon icon={HardDriveDownload} color={backupTone} size="sm" />}
            label={backupAlert.state === 'failed'
              ? t('backup.health.failed', { list: backupAlert.failed.join(', ') })
              : t(`backup.health.${backupAlert.state}`, { days: RESTORE_TEST_DAYS })}
            labelLines={3}
            href="/backups"
            description={backupAlert.last_success_at ? t('backup.health.lastSuccess', { date: fmt.date(backupAlert.last_success_at) }) : undefined}
            endContent={<Icon icon={ChevronRight} color="secondary" size="sm" label={t('backup.health.open')} />}
            data-testid="backup-banner"
            data-backup-banner={backupAlert.state}
          />
        )}
      </VStack>
    </Card>
  )
}
