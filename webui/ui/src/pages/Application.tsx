// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Une application en ligne (1.6.0, T1) : ce que le dernier test a atteint, outil
// par outil, comment autoriser l'appliance quand une protection l'a bloquée, ce
// qui reste à corriger et l'historique des tests.

import { useState } from 'react'
import { useParams, useSearchParams } from 'react-router'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Code } from '@astryxdesign/core/Code'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Item } from '@astryxdesign/core/Item'
import { Link } from '@astryxdesign/core/Link'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Skeleton } from '@astryxdesign/core/Skeleton'
import { Tab, TabList } from '@astryxdesign/core/TabList'
import { Text } from '@astryxdesign/core/Text'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { Copy, RefreshCw } from 'lucide-react'
import { accessConclusive, accessReasonText, SCAN_ID_HEADER, type ModuleAccess, type Monitoring, type OnlineApplication, type OnlineScan, type SecondAccount, type TestAccount } from '#shared/online'
import type { CveCheck } from '#shared/online-cves'
import type { VersionSource } from '#shared/online-version'
import { scanState } from '../components/dashboard/RecentScans'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { ErrorAlert } from '../components/ErrorAlert'
import { AccessBadge, OpenFindings, shownState } from '../components/online/access'
import { AccountPanel } from '../components/online/account'
import { ApiPanel, type ApiView } from '../components/online/api'
import { CvesPanel } from '../components/online/cves'
import { ChangesPanel, MonitoredBadge, MonitoringPanel } from '../components/online/monitoring'
import { RolesPanel, type RolesView } from '../components/online/roles'
import { RoutesPanel, type RoutesView } from '../components/online/routes'
import { ScriptsPanel, type ScriptsView } from '../components/online/scripts'
import { DnsPanel, TlsPanel, type DnsView, type TlsView } from '../components/online/tls'
import { VersionPanel, VersionSourcePanel, type VersionView } from '../components/online/version'
import { Panel } from '../components/Panel'
import { ApiError } from '../lib/api'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useLiveQuery } from '../lib/useLiveQuery'
import { PageFrame } from '../shell/PageFrame'

interface Detail { application: OnlineApplication, scans: OnlineScan[], monitoring: Monitoring | null, account: TestAccount | null, second_account: SecondAccount | null, roles: RolesView | null, api: ApiView | null, routes: RoutesView | null, tls: TlsView | null, scripts: ScriptsView | null, dns: DnsView | null, cves: CveCheck[], version: VersionView | null, version_source: VersionSource | null, ready: string[] }

/** Faits mesurés d'un outil ; une mesure absente n'est pas affichée. */
function ModuleFacts({ m }: { m: ModuleAccess }) {
  const { t, tn, locale } = useI18n()
  const facts: [string, string][] = []
  if (m.rate !== null) facts.push([t('online.rate'), [t('online.rateValue', { rate: m.rate }), m.slowdowns ? tn('online.slowdowns', m.slowdowns) : ''].filter(Boolean).join(', ')])
  if (m.baseline_ms !== null && m.during_ms !== null) facts.push([t('online.response'), t('online.responseValue', { before: m.baseline_ms, during: m.during_ms })])
  if (m.refused !== null && m.probes) facts.push([t('online.probes'), t('online.probesValue', { refused: m.refused, probes: m.probes })])
  if (m.tested !== null && m.planned !== null) facts.push([t('online.tested'), t('online.testedValue', { tested: m.tested, planned: m.planned })])
  if (m.session && m.state !== 'login-failed') facts.push([t('online.session'), m.session.during ? tn('online.sessionChecks', m.session.checks) : t('online.sessionStart')])
  return (
    <VStack gap={2} as="li" data-testid={`access-${m.module_id}`}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text weight="medium">{m.module_id}</Text>
        <AccessBadge state={m.state} />
        {m.reason && <Text type="supporting" color="secondary">{[accessReasonText(m.reason, locale), m.account === 2 ? t('online.account2Failed') : ''].filter(Boolean).join(' ')}</Text>}
      </HStack>
      {facts.length > 0 && (
        <MetadataList columns="multi">
          {facts.map(([label, value]) => <MetadataListItem key={label} label={label}>{value}</MetadataListItem>)}
        </MetadataList>
      )}
    </VStack>
  )
}

/** Conseils pour laisser passer l'appliance, seulement quand une protection a refusé des requêtes. */
function AllowAdvice({ targetId }: { targetId: string }) {
  const { t } = useI18n()
  const showToast = useToast()
  const header = `${SCAN_ID_HEADER}: ${targetId}`
  async function copy() {
    try {
      await navigator.clipboard.writeText(header)
      showToast({ body: t('online.copied') })
    }
    catch {
      // presse-papiers indisponible : l'en-tête reste sélectionnable
    }
  }
  return (
    <Panel title={t('online.allowTitle')} testId="allow-advice">
      <Text as="p" display="block">{t('online.allowIntro')}</Text>
      <Text as="p" display="block">{t('online.allowAddress')}</Text>
      <Text as="p" display="block" color="secondary">{t('online.allowHeader')}</Text>
      <HStack gap={2} vAlign="center">
        <Code>{header}</Code>
        <IconButton label={t('online.copy')} variant="ghost" size="sm" icon={<Icon icon={Copy} />} onClick={() => void copy()} />
      </HStack>
    </Panel>
  )
}

function ScanRow({ scan }: { scan: OnlineScan }) {
  const { t, te } = useI18n()
  const fmt = useFormat()
  const state = scanState(scan)
  return (
    <Item
      as="li"
      href={`/scans/${encodeURIComponent(scan.id)}`}
      label={t('online.scan', { number: scan.number })}
      description={[fmt.date(scan.finished_at ?? scan.queued_at), te(state.key) ? t(state.key) : scan.status, scan.mode && t(`online.modes.${scan.mode}`)].filter(Boolean).join(' · ')}
      endContent={(
        <HStack gap={1} wrap="wrap" hAlign="end">
          {scan.monitored && <MonitoredBadge />}
          {scan.targeted && <Badge variant="neutral" label={t('online.targeted')} />}
          {scan.access && <AccessBadge state={scan.access} />}
        </HStack>
      )}
      data-testid={`history-${scan.id}`}
    />
  )
}

const TABS = ['summary', 'checks', 'settings'] as const

function Content({ detail, reload }: { detail: Detail, reload: () => Promise<void> }) {
  const { t, tn } = useI18n()
  const app = detail.application
  const last = app.last_scan
  const exploited = detail.cves.filter(c => c.state === 'found')
  const state = shownState(app)
  const concluded = last?.access ? accessConclusive(last.access) : false
  // Onglet dans l'adresse : un lien ou un retour en arrière y ramène.
  const [params, setParams] = useSearchParams()
  const tab = TABS.find(v => v === params.get('tab')) ?? 'summary'
  const refused = last?.modules.some(m => (m.state === 'blocked' && m.reason !== 'redirected') || m.state === 'filtered')
  return (
    <>
      <Banner
        status={state === 'reached' ? 'success' : concluded || !last || !last.access ? 'info' : 'warning'}
        title={t(`online.states.${state}`)}
        description={t(`online.stateHelp.${state}`)}
        collapsible={false}
        data-testid="access-summary"
      />
      {exploited.length > 0 && (
        <Banner
          status="error"
          title={tn('online.cvesFound', exploited.length)}
          description={exploited.slice(0, 5).map(c => c.cve).join(', ')}
          endContent={tab === 'checks' ? undefined : <Button label={t('online.cvesOpen')} size="sm" variant="ghost" onClick={() => setParams({ tab: 'checks' }, { replace: true })} />}
          collapsible={false}
          data-testid="exploited"
        />
      )}
      {detail.version && (detail.version.state === 'refused' || detail.version.state === 'modified') && (
        <Banner
          status={detail.version.state === 'refused' ? 'error' : 'warning'}
          title={t(`online.versionStates.${detail.version.state}`)}
          description={t(`online.versionHelpOf.${detail.version.state}`)}
          endContent={tab === 'checks' ? undefined : <Button label={t('online.versionSee')} size="sm" variant="ghost" onClick={() => setParams({ tab: 'checks' }, { replace: true })} />}
          collapsible={false}
          data-testid="version-banner"
        />
      )}
      <TabList value={tab} onChange={v => setParams(v === 'summary' ? {} : { tab: v }, { replace: true })} hasDivider aria-label={t('online.tabs.label')}>
        {TABS.map(v => <Tab key={v} value={v} label={t(`online.tabs.${v}`)} />)}
      </TabList>
      {tab === 'summary' && <Summary detail={detail} reload={reload} refused={!!refused} />}
      {tab === 'checks' && (
        <>
          <CvesPanel targetId={app.id} cves={detail.cves} ready={detail.ready.includes('nuclei')} startable={app.state === 'active' && app.project_id !== null} onStarted={reload} />
          <VersionPanel version={detail.version} ready={detail.ready.includes('online-check')} hasProject={app.project_id !== null} />
          <TlsPanel tls={detail.tls} ready={detail.ready.includes('sslyze')} />
          <DnsPanel dns={detail.dns} />
          <ScriptsPanel scripts={detail.scripts} ready={detail.ready.includes('web-scripts')} />
          <RolesPanel roles={detail.roles} ready={detail.ready.includes('roles-check')} hasAccount={detail.account !== null} hasSecond={detail.second_account !== null} />
          <ApiPanel data={detail.api} ready={detail.ready.includes('schemathesis')} />
          <RoutesPanel routes={detail.routes} ready={detail.ready.includes('online-check')} />
        </>
      )}
      {tab === 'settings' && (
        <>
          <AccountPanel targetId={app.id} url={app.url} account={detail.account} onSaved={reload} />
          <AccountPanel second targetId={app.id} url={app.url} account={detail.second_account} first={detail.account} onSaved={reload} />
          <VersionSourcePanel targetId={app.id} source={detail.version_source} onSaved={reload} />
          {detail.monitoring && <MonitoringPanel targetId={app.id} monitoring={detail.monitoring} onSaved={reload} />}
        </>
      )}
    </>
  )
}

function Summary({ detail, reload, refused }: { detail: Detail, reload: () => Promise<void>, refused: boolean }) {
  const { t } = useI18n()
  const fmt = useFormat()
  const app = detail.application
  const last = app.last_scan
  return (
    <>
      <Panel title={t('online.facts')} actions={<TestButton app={app} onStarted={reload} />}>
        <MetadataList columns="multi">
          <MetadataListItem label={t('online.url')}><Text wordBreak="break-all">{app.url}</Text></MetadataListItem>
          <MetadataListItem label={t('online.kind')}>{t(`online.kinds.${app.kind}`)}</MetadataListItem>
          <MetadataListItem label={t('online.mode')}>{t(`online.modes.${app.mode}`)}</MetadataListItem>
          <MetadataListItem label={t('online.project')}>
            {app.project_id ? <Link href={`/projects/${encodeURIComponent(app.project_id)}`}>{app.project_name ?? app.project_id}</Link> : t('online.noProject')}
          </MetadataListItem>
        </MetadataList>
      </Panel>
      {refused && <AllowAdvice targetId={app.id} />}
      <Panel title={t('online.accessTitle')} help={t('online.accessHelp')} testId="access">
        {last?.modules.length
          ? <VStack as="ul" gap={5}>{last.modules.map(m => <ModuleFacts key={m.module_id} m={m} />)}</VStack>
          : <Text as="p" display="block" color="secondary">{t(last ? 'online.accessNone' : 'online.stateHelp.never')}</Text>}
      </Panel>
      <Panel
        title={t('online.findingsTitle')}
        testId="open-findings"
        actions={app.findings_scan_id ? <Button label={t('online.findingsOpen')} href={`/findings?scan_id=${encodeURIComponent(app.findings_scan_id)}&category=dast`} size="sm" variant="ghost" /> : undefined}
      >
        <OpenFindings counts={app.findings} partial={app.findings_partial} />
        {app.findings_at && <Text type="supporting" color="secondary">{t('online.findingsFrom', { date: fmt.date(app.findings_at) })}</Text>}
      </Panel>
      <ChangesPanel targetId={app.id} scans={detail.scans} />
      <Panel title={t('online.historyTitle')} testId="history">
        {detail.scans.length
          ? <VStack as="ul" gap={0}>{detail.scans.map(s => <ScanRow key={s.id} scan={s} />)}</VStack>
          : <Text as="p" display="block" color="secondary">{t('online.historyEmpty')}</Text>}
      </Panel>
    </>
  )
}

/** Test en lecture seule, à la demande d'un opérateur ; le mode actif garde sa confirmation dans « Cibles DAST ». */
function TestButton({ app, onStarted }: { app: OnlineApplication, onStarted: () => Promise<void> }) {
  const { t, te } = useI18n()
  const { api, can, errorMessage } = useSession()
  const showToast = useToast()
  const [busy, setBusy] = useState(false)
  if (app.running) return <Badge variant="info" label={t('online.running')} />
  if (!can('operator') || app.state !== 'active' || !app.project_id) return null
  async function start() {
    setBusy(true)
    try {
      await api(`/api/dast/targets/${encodeURIComponent(app.id)}/scans`, { method: 'POST', body: { mode: 'passive' } })
      showToast({ body: t('online.testStarted', { name: app.name }) })
      await onStarted()
    }
    catch (err) {
      const reason = err instanceof ApiError ? err.reason : undefined
      showToast({ type: 'error', body: reason && te(`dast.reasons.${reason}`) ? t(`dast.reasons.${reason}`) : errorMessage(err) })
    }
    finally {
      setBusy(false)
    }
  }
  return (
    <HStack gap={2}>
      <Button label={t('online.test')} variant="primary" size="sm" isLoading={busy} onClick={() => void start()} />
      <ActiveTestButton app={app} onStarted={onStarted} />
    </HStack>
  )
}

/**
 * 1.6.19 : test actif (agent navigateur…) d'une application confirmée en actif, par une personne admin, après
 * une modale qui dit ce qui part vers la cible ; avertissement en plus pour une cible permanente.
 */
function ActiveTestButton({ app, onStarted }: { app: OnlineApplication, onStarted: () => Promise<void> }) {
  const { t, te } = useI18n()
  const { api, can, errorMessage } = useSession()
  const showToast = useToast()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  if (!can('admin') || app.mode !== 'active') return null
  async function start() {
    setBusy(true)
    try {
      await api(`/api/dast/targets/${encodeURIComponent(app.id)}/scans`, { method: 'POST', body: { mode: 'active' } })
      setOpen(false)
      showToast({ body: t('online.testActiveStarted', { name: app.name }) })
      await onStarted()
    }
    catch (err) {
      const reason = err instanceof ApiError ? err.reason : undefined
      showToast({ type: 'error', body: reason && te(`dast.reasons.${reason}`) ? t(`dast.reasons.${reason}`) : errorMessage(err) })
    }
    finally {
      setBusy(false)
    }
  }
  return (
    <>
      <Button label={t('online.testActive')} variant="secondary" size="sm" onClick={() => setOpen(true)} data-testid="test-active" />
      <ConfirmDialog
        isOpen={open}
        onOpenChange={setOpen}
        title={t('online.testActiveTitle', { name: app.name })}
        body={t('online.testActiveBody', { url: app.url })}
        confirmLabel={t('online.testActive')}
        isDestructive
        isLoading={busy}
        onConfirm={() => void start()}
      >
        {app.kind === 'permanent' && (
          <Banner status="error" title={t('dast.scanModal.permanentWarning', { url: app.url })} collapsible={false} data-testid="test-active-permanent" />
        )}
      </ConfirmDialog>
    </>
  )
}

export default function ApplicationPage() {
  const { t } = useI18n()
  const { id = '' } = useParams()
  const detail = useLiveQuery<Detail>(`/api/applications/${encodeURIComponent(id)}`, 15_000)
  return (
    <PageFrame
      title={detail.data?.application.name ?? t('online.title')}
      actions={(
        <>
          <Button label={t('online.back')} href="/applications" variant="ghost" size="sm" />
          <IconButton label={t('online.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={detail.loading} onClick={() => void detail.reload()} />
        </>
      )}
    >
      {detail.failed && !detail.data && <ErrorAlert title={t('online.notFound')} />}
      {!detail.data && !detail.failed && <Skeleton height={240} />}
      {detail.data && <Content detail={detail.data} reload={detail.reload} />}
    </PageFrame>
  )
}
