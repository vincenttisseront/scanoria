// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T9 (1.6.18) : version en ligne comparée à la dernière release validée. Ce qui
// a permis de la reconnaître est toujours dit ; une version qui ne se laisse
// pas identifier est « inconnue », jamais « conforme ».

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { Code } from '@astryxdesign/core/Code'
import { HStack } from '@astryxdesign/core/HStack'
import { Link } from '@astryxdesign/core/Link'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Switch } from '@astryxdesign/core/Switch'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { VERSION_KEY_RE, VERSION_PATH_RE, type VersionSource, type VersionState, type VersionVerdict } from '#shared/online-version'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { useSession } from '../../lib/session'
import { FormDialog } from '../FormDialog'
import { Panel } from '../Panel'

export interface VersionView extends VersionVerdict { scan_id: string, scan_number: number, at: string, complete: boolean }

const VARIANT: Record<VersionState, 'success' | 'warning' | 'error' | 'info' | 'neutral'> = {
  validated: 'success', announced: 'info', compatible: 'info', modified: 'warning', older: 'warning', refused: 'error', unscanned: 'warning', unlisted: 'warning', unknown: 'neutral',
}
const SHOWN = 10

type Release = NonNullable<VersionVerdict['release']>
function ReleaseName({ r }: { r: Release }) {
  const { t } = useI18n()
  const fmt = useFormat()
  return (
    <>
      {r.scan_id ? <Link href={`/releases/${encodeURIComponent(r.scan_id)}`}>{r.tag}</Link> : r.tag}
      {[t(`online.versionRelease.${r.status}`), r.at ? fmt.date(r.at) : ''].filter(Boolean).map(s => `, ${s}`).join('')}
    </>
  )
}

/** Comment la version a été reconnue, en une phrase par source. */
function Evidence({ v }: { v: VersionView }) {
  const { t, tn } = useI18n()
  const same = v.compared - v.changed.length
  return (
    <>
      {v.announced
        ? <Text as="p" display="block" wordBreak="break-word">{t(`online.versionFrom.${v.announced.from}`, { value: v.announced.value, path: v.announced.where })}</Text>
        : <Text as="p" display="block">{t('online.versionSilent')}</Text>}
      {v.commit_differs && <Text as="p" display="block">{t('online.versionCommit')}</Text>}
      <Text as="p" display="block">
        {v.compared === 0 ? t('online.versionNoFiles') : v.release ? tn('online.versionSame', v.compared, { same, tag: v.release.tag }) : tn('online.versionOther', v.compared)}
      </Text>
    </>
  )
}

function Changed({ files }: { files: string[] }) {
  const { t, tn } = useI18n()
  const [all, setAll] = useState(false)
  if (!files.length) return null
  return (
    <VStack gap={1} data-testid="version-changed">
      <Text weight="medium">{t('online.versionChanged')}</Text>
      <Text type="supporting" color="secondary">{t('online.versionChangedHelp')}</Text>
      <VStack as="ul" gap={1}>
        {files.slice(0, all ? undefined : SHOWN).map(f => <li key={f}><Code>{f}</Code></li>)}
      </VStack>
      {!all && files.length > SHOWN && <HStack><Button size="sm" variant="ghost" label={tn('online.versionMore', files.length - SHOWN)} onClick={() => setAll(true)} /></HStack>}
    </VStack>
  )
}

function Report({ v }: { v: VersionView }) {
  const { t, tn } = useI18n()
  const fmt = useFormat()
  return (
    <>
      <VStack gap={1}>
        <HStack gap={2} vAlign="center" wrap="wrap"><Badge variant={VARIANT[v.state]} label={t(`online.versionStates.${v.state}`)} /></HStack>
        <Text as="p" display="block" data-testid="version-help">{v.state === 'unknown' ? t(`online.versionReasons.${v.reason ?? 'no-sign'}`) : t(`online.versionHelpOf.${v.state}`)}</Text>
      </VStack>
      <MetadataList columns="multi">
        <MetadataListItem label={t('online.versionOnline')}>{v.release ? <ReleaseName r={v.release} /> : t('online.versionUnknown')}</MetadataListItem>
        <MetadataListItem label={t('online.versionLatest')}>{v.latest ? <ReleaseName r={v.latest} /> : t('online.versionNoLatest')}</MetadataListItem>
        {v.behind > 0 && <MetadataListItem label={t('online.versionBehind')}>{tn('online.versionBehindCount', v.behind)}</MetadataListItem>}
      </MetadataList>
      <VStack gap={1}>
        <Text weight="medium">{t('online.versionProof')}</Text>
        <Evidence v={v} />
        {!v.complete && <Text as="p" display="block" color="secondary">{t('online.versionPartial')}</Text>}
      </VStack>
      <Changed files={v.changed} />
      <Text type="supporting" color="secondary">
        <Link href={`/scans/${encodeURIComponent(v.scan_id)}`}>{t('online.scan', { number: v.scan_number })}</Link>
        {`, ${fmt.date(v.at)}`}
      </Text>
    </>
  )
}

export function VersionPanel({ version, ready, hasProject }: { version: VersionView | null, ready: boolean, hasProject: boolean }) {
  const { t } = useI18n()
  return (
    <Panel title={t('online.versionTitle')} help={t('online.versionHelp')} testId="version">
      {version && <Report v={version} />}
      {!version && (ready || !hasProject) && <Text as="p" display="block" color="secondary">{t(hasProject ? 'online.versionWaiting' : 'online.versionNoProject')}</Text>}
      {!ready && (
        <Text as="p" display="block" color="secondary">
          {t(version ? 'online.routesStopped' : 'online.versionInstall')}
          {' '}
          <Link href="/catalog">{t('online.routesCatalog')}</Link>
        </Text>
      )}
    </Panel>
  )
}

/** Réglage facultatif : où l'application annonce sa version. */
export function VersionSourcePanel({ targetId, source, onSaved }: { targetId: string, source: VersionSource | null, onSaved: () => Promise<void> }) {
  const { t } = useI18n()
  const { api, can, errorMessage } = useSession()
  const showToast = useToast()
  const [form, setForm] = useState<{ auto: boolean, path: string, key: string } | null>(null)
  const [saving, setSaving] = useState(false)
  const path = form?.path.trim() ?? ''
  const key = form?.key.trim() ?? ''
  const badPath = path !== '' && !VERSION_PATH_RE.test(path)
  const badKey = key !== '' && !VERSION_KEY_RE.test(key)

  async function save() {
    if (!form) return
    setSaving(true)
    try {
      await api(`/api/applications/${encodeURIComponent(targetId)}/version-source`, { method: 'PUT', body: { source: form.auto ? null : { path, key: key || null } } })
      setForm(null)
      showToast({ body: t('online.versionSaved') })
      await onSaved()
    }
    catch (err) {
      showToast({ type: 'error', body: errorMessage(err) })
    }
    finally {
      setSaving(false)
    }
  }

  return (
    <Panel
      title={t('online.versionSourceTitle')}
      help={t('online.versionSourceHelp')}
      testId="version-source"
      actions={can('operator') ? <Button label={t('online.versionSourceEdit')} size="sm" variant="ghost" onClick={() => setForm({ auto: !source, path: source?.path ?? '', key: source?.key ?? '' })} /> : undefined}
    >
      {source
        ? (
            <MetadataList columns="multi">
              <MetadataListItem label={t('online.versionPath')}><Code>{source.path}</Code></MetadataListItem>
              {source.key && <MetadataListItem label={t('online.versionKey')}><Code>{source.key}</Code></MetadataListItem>}
            </MetadataList>
          )
        : <Text as="p" display="block">{t('online.versionAuto')}</Text>}
      <FormDialog
        isOpen={form !== null}
        onOpenChange={open => !open && setForm(null)}
        title={t('online.versionSourceTitle')}
        submitLabel={t('common.save')}
        isLoading={saving}
        isSubmitDisabled={!form || (!form.auto && (path === '' || badPath || badKey))}
        onSubmit={() => void save()}
        testId="version-source-dialog"
      >
        <Switch label={t('online.versionAutoSwitch')} value={form?.auto ?? true} onChange={v => setForm(f => f && { ...f, auto: v })} />
        {form && !form.auto && (
          <>
            <TextInput label={t('online.versionPath')} description={t('online.versionPathHelp')} isRequired status={badPath ? { type: 'error', message: t('online.versionPathBad') } : undefined} value={form.path} onChange={v => setForm(f => f && { ...f, path: v })} />
            <TextInput label={t('online.versionKey')} description={t('online.versionKeyHelp')} status={badKey ? { type: 'error', message: t('online.versionKeyBad') } : undefined} value={form.key} onChange={v => setForm(f => f && { ...f, key: v })} />
          </>
        )}
      </FormDialog>
    </Panel>
  )
}
