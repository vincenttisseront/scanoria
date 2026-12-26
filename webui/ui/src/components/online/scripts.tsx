// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T7 (1.6.13) : bibliothèques JavaScript et scripts tiers envoyés aux
// utilisateurs. Un script non lu ou non reconnu le dit.

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { HStack } from '@astryxdesign/core/HStack'
import { Link } from '@astryxdesign/core/Link'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { unreadScripts, type ScriptsReport, type ServedLibrary } from '#shared/online-scripts'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { Panel } from '../Panel'
import { SeverityBadge } from '../SeverityBadge'

export interface ScriptsView extends ScriptsReport { scan_id: string, scan_number: number, at: string }

function Library({ lib }: { lib: ServedLibrary }) {
  const { t, tn } = useI18n()
  const [open, setOpen] = useState(false)
  const worst = lib.vulns[0]
  const more = lib.vulns_total - lib.vulns.length
  return (
    <VStack as="li" gap={1}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        {worst ? <SeverityBadge severity={worst.severity} /> : <Badge variant="neutral" label={t('online.scriptsNoVuln')} />}
        <Text weight="medium" wordBreak="break-word">{`${lib.name} ${lib.version}`}</Text>
        {lib.third_party && <Badge variant="info" label={t('online.scriptsThird')} />}
        {worst && <Button size="sm" variant="ghost" label={open ? t('online.scriptsHide') : tn('online.scriptsVulns', lib.vulns_total)} onClick={() => setOpen(!open)} />}
      </HStack>
      <Text type="supporting" color="secondary" wordBreak="break-all">
        {`${t(lib.by === 'content' ? 'online.scriptsByContent' : 'online.scriptsByUrl')} ${lib.urls.join(', ')}`}
      </Text>
      {worst && <Text type="supporting" color="secondary">{lib.fixed_in ? t('online.scriptsFixed', { version: lib.fixed_in }) : t('online.scriptsNoFix')}</Text>}
      {open && (
        <VStack as="ul" gap={1.5}>
          {lib.vulns.map((v, i) => (
            <HStack as="li" key={`${v.ids[0] ?? ''}${i}`} gap={2} vAlign="center" wrap="wrap">
              <SeverityBadge severity={v.severity} />
              <Text type="supporting" wordBreak="break-word">{[v.ids.join(', '), v.summary].filter(Boolean).join(' : ')}</Text>
            </HStack>
          ))}
          {more > 0 && <Text type="supporting" color="secondary">{tn('online.scriptsMore', more)}</Text>}
        </VStack>
      )}
    </VStack>
  )
}

function Report({ data }: { data: ScriptsView }) {
  const { t, tn } = useI18n()
  const fmt = useFormat()
  const [all, setAll] = useState(false)
  const vulnerable = data.libraries.filter(l => l.vulns_total > 0)
  const others = data.libraries.filter(l => l.vulns_total === 0)
  const unread = unreadScripts(data)
  return (
    <>
      <Text as="p" display="block">{vulnerable.length ? tn('online.scriptsFound', vulnerable.length) : t('online.scriptsNone')}</Text>
      {(unread > 0 || data.states.unknown > 0) && (
        <Text as="p" display="block" color="secondary">
          {[data.states.unknown ? tn('online.scriptsUnknown', data.states.unknown) : '', unread ? tn('online.scriptsUnread', unread) : ''].filter(Boolean).join(' ')}
        </Text>
      )}
      {!data.complete && <Text as="p" display="block" color="secondary">{t('online.scriptsPartial')}</Text>}
      {data.libraries.length > 0 && (
        <VStack as="ul" gap={4} data-testid="libraries">
          {[...vulnerable, ...(all || !vulnerable.length ? others : [])].map(l => <Library key={`${l.name} ${l.version}`} lib={l} />)}
        </VStack>
      )}
      {vulnerable.length > 0 && others.length > 0 && (
        <HStack><Button size="sm" variant="secondary" label={all ? t('online.scriptsHide') : tn('online.scriptsOthers', others.length)} onClick={() => setAll(!all)} /></HStack>
      )}
      <VStack gap={2}>
        <Text weight="medium">{t('online.scriptsThirdTitle')}</Text>
        <Text type="supporting" color="secondary">{data.third_total ? t('online.scriptsThirdHelp') : t('online.scriptsThirdNone')}</Text>
        {data.third_parties.length > 0 && (
          <VStack as="ul" gap={1.5} data-testid="third-parties">
            {data.third_parties.map(h => (
              <HStack as="li" key={h.host} gap={2} vAlign="center" wrap="wrap">
                <Text type="code" wordBreak="break-all">{h.host}</Text>
                <Text type="supporting" color="secondary">{tn('online.scriptsCount', h.scripts)}</Text>
                {h.without_integrity > 0 && <Badge variant="neutral" label={tn('online.scriptsIntegrity', h.without_integrity)} />}
              </HStack>
            ))}
          </VStack>
        )}
      </VStack>
      <Text type="supporting" color="secondary">
        <Link href={`/scans/${encodeURIComponent(data.scan_id)}`}>{t('online.scan', { number: data.scan_number })}</Link>
        {`, ${fmt.date(data.at)}`}
      </Text>
    </>
  )
}

export function ScriptsPanel({ scripts, ready }: { scripts: ScriptsView | null, ready: boolean }) {
  const { t } = useI18n()
  return (
    <Panel title={t('online.scriptsTitle')} help={t('online.scriptsHelp')} testId="scripts">
      {scripts && <Report data={scripts} />}
      {!scripts && ready && <Text as="p" display="block" color="secondary">{t('online.scriptsWaiting')}</Text>}
      {!ready && (
        <Text as="p" display="block" color="secondary">
          {t(scripts ? 'online.scriptsStopped' : 'online.scriptsInstall')}
          {' '}
          <Link href="/catalog">{t('online.routesCatalog')}</Link>
        </Text>
      )}
    </Panel>
  )
}
