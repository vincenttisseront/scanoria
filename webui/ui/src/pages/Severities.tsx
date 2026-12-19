// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Normalisation des gravités (G5) : pour chaque module, gravité native →
// gravité normalisée. Lignes créées automatiquement au premier résultat ; un
// administrateur peut les modifier (audité), avec la valeur d'origine affichée
// et un retour à l'origine.

import { useCallback, useEffect, useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { Text } from '@astryxdesign/core/Text'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { RefreshCw, Undo2 } from 'lucide-react'
import { SEVERITIES, type Severity } from '#shared/analysis'
import { SeverityBadge } from '../components/SeverityBadge'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { PageFrame } from '../shell/PageFrame'

export type SeverityRow = {
  module_id: string
  native: string
  severity: Severity
  origin: Severity
  builtin: boolean
  updated_by: string | null
  updated_at: string
}

/** Lignes regroupées par module, dans l'ordre reçu. */
export function byModule(rows: SeverityRow[]): [string, SeverityRow[]][] {
  const out = new Map<string, SeverityRow[]>()
  for (const r of rows) out.set(r.module_id, [...(out.get(r.module_id) ?? []), r])
  return [...out.entries()]
}

const rowKey = (r: SeverityRow) => `${r.module_id}:${r.native}`

export default function SeveritiesPage() {
  const { t } = useI18n()
  const session = useSession()
  const { api, errorMessage } = session
  const isAdmin = session.can('admin')
  const fmt = useFormat()
  const showToast = useToast()
  const [rows, setRows] = useState<SeverityRow[]>([])
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setRows((await api<{ items: SeverityRow[] }>('/api/severity-maps')).items)
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      setLoading(false)
    }
  }, [api, errorMessage, showToast])

  useEffect(() => {
    void load()
  }, [load])

  async function save(r: SeverityRow, severity: Severity | null) {
    setSaving(rowKey(r))
    try {
      await api('/api/severity-maps', { method: 'PATCH', body: { module_id: r.module_id, native: r.native, severity } })
      showToast({ body: t('findings.severities.saved') })
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      await load()
      setSaving(null)
    }
  }

  const options = SEVERITIES.map(s => ({ value: s, label: t(`findings.severity.${s}`) }))
  const columns: TableColumn<SeverityRow>[] = [
    { key: 'native', header: t('findings.severities.native'), renderCell: r => <Text type="code">{r.native}</Text> },
    { key: 'origin', header: t('findings.severities.origin'), renderCell: r => <SeverityBadge severity={r.origin} /> },
    {
      key: 'severity',
      header: t('findings.severities.current'),
      renderCell: r => (
        <HStack gap={2} vAlign="center" wrap="wrap" data-testid={`map-${rowKey(r)}`}>
          {isAdmin
            ? (
                <Selector
                  label={`${t('findings.severities.current')} : ${r.module_id} ${r.native}`}
                  isLabelHidden
                  size="sm"
                  width={160}
                  value={r.severity}
                  options={options}
                  isDisabled={saving !== null}
                  onChange={v => v && v !== r.severity && void save(r, v as Severity)}
                />
              )
            : <SeverityBadge severity={r.severity} />}
          {saving === rowKey(r) && <Spinner size="sm" label={t('app.loading')} />}
          {!r.builtin && (
            <Text type="supporting" color="secondary">
              {`${t('findings.severities.modified')} ${r.updated_by ? t('findings.severities.by', { user: r.updated_by, date: fmt.date(r.updated_at) }) : ''}`.trim()}
            </Text>
          )}
        </HStack>
      ),
    },
    {
      key: 'reset',
      header: '',
      align: 'end',
      renderCell: r => (isAdmin && !r.builtin
        ? <Button label={t('findings.severities.reset')} variant="ghost" size="sm" icon={<Icon icon={Undo2} />} isLoading={saving === rowKey(r)} onClick={() => void save(r, null)} />
        : null),
    },
  ]
  const modules = byModule(rows)

  return (
    <PageFrame
      title={t('findings.severities.title')}
      actions={<IconButton label={t('common.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={loading} onClick={() => void load()} />}
    >
      <Text as="p" display="block" color="secondary">{t('findings.severities.help')}</Text>
      {!isAdmin && <Banner status="info" collapsible={false} title={t('findings.severities.readOnly')} />}
      {!modules.length && (loading
        ? <Spinner label={t('app.loading')} />
        : <Text as="p" display="block" color="secondary">{t('findings.severities.none')}</Text>)}
      {modules.map(([moduleId, list]) => (
        <VStack key={moduleId} gap={2}>
          <Heading level={2}>{moduleId}</Heading>
          <Table data={list} columns={columns} idKey={rowKey} density="compact" />
        </VStack>
      ))}
    </PageFrame>
  )
}
