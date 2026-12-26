// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T10 (1.6.17) : failles exploitées signalées par la veille, et ce que
// l'application en ligne en a montré. « Rien vu » n'est jamais « corrigé », et
// un modèle trop risqué pour la production dit comment le lancer autrement.

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { HStack } from '@astryxdesign/core/HStack'
import { Link } from '@astryxdesign/core/Link'
import { Text } from '@astryxdesign/core/Text'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import type { CveCheck } from '#shared/online-cves'
import { ApiError } from '../../lib/api'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { useSession } from '../../lib/session'
import { Panel } from '../Panel'

type State = CveCheck['state']

const VARIANT: Record<State, 'warning' | 'error' | 'info' | 'neutral'> = {
  'found': 'error', 'no-match': 'info', 'hidden': 'warning', 'unsafe': 'warning', 'no-template': 'neutral', 'not-tested': 'warning', 'waiting': 'neutral', 'running': 'info',
}
/** Ce qui demande une action d'abord. */
const ORDER: readonly State[] = ['found', 'running', 'waiting', 'hidden', 'unsafe', 'not-tested', 'no-template', 'no-match']
const SHOWN = 10

function Row({ c }: { c: CveCheck }) {
  const { t } = useI18n()
  const fmt = useFormat()
  const why = c.state === 'waiting' && c.hold ? t(`online.cvesHold.${c.hold}`) : t(`online.cvesHelpOf.${c.state}`)
  return (
    <VStack as="li" gap={0.5} data-testid={`cve-${c.cve}`}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Badge variant={VARIANT[c.state]} label={t(`online.cvesStates.${c.state}`)} />
        <Link href={`/veille?q=${encodeURIComponent(c.cve)}`}>{c.cve}</Link>
        {c.reasons.map(r => <Badge key={r} variant="neutral" label={t(`online.cvesReasons.${r}`)} />)}
      </HStack>
      <Text type="supporting" wordBreak="break-word">
        {c.open ? (c.component ? t('online.cvesComponent', { component: c.component }) : t('online.cvesInCode')) : t('online.cvesClosed')}
      </Text>
      <Text type="supporting" color="secondary">
        {why}
        {c.scan && (
          <>
            {' '}
            <Link href={`/scans/${encodeURIComponent(c.scan.id)}`}>{t('online.scan', { number: c.scan.number })}</Link>
            {`, ${fmt.date(c.scan.at)}`}
          </>
        )}
      </Text>
    </VStack>
  )
}

function CheckButton({ targetId, onStarted }: { targetId: string, onStarted: () => Promise<void> }) {
  const { t, te, tn } = useI18n()
  const { api, errorMessage } = useSession()
  const showToast = useToast()
  const [busy, setBusy] = useState(false)
  async function start() {
    setBusy(true)
    try {
      const r = await api<{ count: number }>(`/api/applications/${encodeURIComponent(targetId)}/cve-checks`, { method: 'POST' })
      showToast({ body: tn('online.cvesStarted', r.count) })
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
  return <Button label={t('online.cvesCheck')} size="sm" variant="ghost" isLoading={busy} onClick={() => void start()} />
}

export function CvesPanel({ targetId, cves, ready, startable, onStarted }: {
  targetId: string
  cves: CveCheck[]
  ready: boolean
  /** Cible active, rattachée à un projet. */
  startable: boolean
  onStarted: () => Promise<void>
}) {
  const { t, tn } = useI18n()
  const { can } = useSession()
  const [all, setAll] = useState(false)
  const rows = [...cves].sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state))
  const running = cves.some(c => c.state === 'running')
  const seen = cves.filter(c => c.state === 'found').length
  return (
    <Panel
      title={t('online.cvesTitle')}
      help={t('online.cvesHelp')}
      testId="cves"
      actions={startable && ready && !running && can('operator') ? <CheckButton targetId={targetId} onStarted={onStarted} /> : undefined}
    >
      {cves.length === 0 && ready && <Text as="p" display="block" color="secondary">{t('online.cvesEmpty')}</Text>}
      {!ready && (
        <Text as="p" display="block" color="secondary">
          {t('online.cvesInstall')}
          {' '}
          <Link href="/catalog">{t('online.routesCatalog')}</Link>
        </Text>
      )}
      {cves.length > 0 && (
        <>
          <Text as="p" display="block">{seen ? tn('online.cvesFound', seen) : t('online.cvesNoneFound')}</Text>
          <VStack as="ul" gap={3}>{rows.slice(0, all ? undefined : SHOWN).map(c => <Row key={c.cve} c={c} />)}</VStack>
          {!all && rows.length > SHOWN && <Button size="sm" variant="ghost" label={tn('online.cvesAll', rows.length - SHOWN)} onClick={() => setAll(true)} />}
        </>
      )}
    </Panel>
  )
}
