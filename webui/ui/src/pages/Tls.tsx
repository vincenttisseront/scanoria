// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// TLS : certificat actif, AC interne (téléchargement), renouvellement, import.

import { useState } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { Divider } from '@astryxdesign/core/Divider'
import { FileInput } from '@astryxdesign/core/FileInput'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Text } from '@astryxdesign/core/Text'
import { TextArea } from '@astryxdesign/core/TextArea'
import { VStack } from '@astryxdesign/core/VStack'
import { Download, RotateCw, Upload } from 'lucide-react'
import { requestParamSchemas } from '#shared/schemas'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { RequestProgress } from '../components/RequestProgress'
import { StateAlert } from '../components/StateAlert'
import { useApplianceState } from '../lib/appliance-state'
import { useFormat } from '../lib/format'
import { useHelperRequest } from '../lib/helper-request'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { PageFrame } from '../shell/PageFrame'

type PemField = 'cert' | 'key' | 'chain'
const FIELDS: PemField[] = ['cert', 'key', 'chain']
const LABELS: Record<PemField, string> = { cert: 'tls.certPem', key: 'tls.keyPem', chain: 'tls.chainPem' }
const MAX_PEM_BYTES = 65536

export function importParams(pem: Record<PemField, string>) {
  return {
    cert_pem: pem.cert.trim() ? `${pem.cert.trim()}\n` : '',
    key_pem: pem.key.trim() ? `${pem.key.trim()}\n` : '',
    ...(pem.chain.trim() ? { chain_pem: `${pem.chain.trim()}\n` } : {}),
  }
}

export default function TlsPage() {
  const { t } = useI18n()
  const isAdmin = useSession().can('admin')
  const fmt = useFormat()
  const { data, state, failed, refresh } = useApplianceState()

  const [renewOpen, setRenewOpen] = useState(false)
  const renewReq = useHelperRequest()
  async function renew() {
    const r = await renewReq.run('/api/system/tls/issue', { force: true })
    setRenewOpen(false)
    if (r) await refresh()
  }

  const [pem, setPem] = useState<Record<PemField, string>>({ cert: '', key: '', chain: '' })
  const [importOpen, setImportOpen] = useState(false)
  const importReq = useHelperRequest()
  const params = importParams(pem)
  const importValid = requestParamSchemas['import-certificate'].safeParse(params).success

  async function loadFile(field: PemField, files: File | File[] | null) {
    const file = Array.isArray(files) ? files[0] : files
    if (!file || file.size > MAX_PEM_BYTES) return
    const text = await file.text()
    setPem(p => ({ ...p, [field]: text }))
  }

  async function doImport() {
    const r = await importReq.run('/api/system/tls/import', params)
    setImportOpen(false)
    // La clé privée ne reste jamais dans le formulaire, même après un échec.
    setPem(p => (r?.status === 'ok' ? { cert: '', key: '', chain: '' } : { ...p, key: '' }))
    if (r) await refresh()
  }

  return (
    <PageFrame title={t('tls.title')}>
      <StateAlert data={data} failed={failed} />

      {state && (
        <VStack gap={3}>
          <Heading level={2}>{t('dashboard.tls')}</Heading>
          <MetadataList>
            <MetadataListItem label={t('tls.mode')}><Text>{t(`tls.modes.${state.tls.mode}`)}</Text></MetadataListItem>
            <MetadataListItem label={t('tls.names')}><Text type="code">{state.tls.subject_alt_names.join(', ') || '—'}</Text></MetadataListItem>
            <MetadataListItem label={t('tls.validity')}><Text>{`${fmt.date(state.tls.not_before)} → ${fmt.date(state.tls.not_after)}`}</Text></MetadataListItem>
            <MetadataListItem label={t('tls.fingerprint')}><Text type="code" data-testid="tls-fingerprint">{fmt.fingerprint(state.tls.fingerprint_sha256)}</Text></MetadataListItem>
          </MetadataList>
          {isAdmin && (
            <HStack gap={4} vAlign="center">
              <Button label={t('tls.renew')} icon={<Icon icon={RotateCw} />} isLoading={renewReq.running} onClick={() => setRenewOpen(true)} />
              <RequestProgress active={renewReq.running} label={renewReq.label} />
            </HStack>
          )}
        </VStack>
      )}

      <Divider />

      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={2}>{t('tls.caTitle')}</Heading>
          <Text as="p" display="block" color="secondary">{t('tls.caHelp')}</Text>
        </VStack>
        {state?.tls.ca_fingerprint_sha256 && (
          <MetadataList>
            <MetadataListItem label={t('tls.caFingerprint')}><Text type="code">{fmt.fingerprint(state.tls.ca_fingerprint_sha256)}</Text></MetadataListItem>
          </MetadataList>
        )}
        <HStack>
          <Button label={t('tls.downloadCa')} icon={<Icon icon={Download} />} href="/api/system/tls/ca" data-testid="download-ca" />
        </HStack>
      </VStack>

      {isAdmin && (
        <>
          <Divider />
          <VStack gap={4}>
            <VStack gap={1}>
              <Heading level={2}>{t('tls.importTitle')}</Heading>
              <Text as="p" display="block" color="secondary">{t('tls.importHelp')}</Text>
            </VStack>
            {FIELDS.map(field => (
              <VStack key={field} gap={2}>
                <TextArea
                  label={t(LABELS[field])}
                  value={pem[field]}
                  rows={5}
                  autoComplete="off"
                  hasSpellCheck={false}
                  isDisabled={importReq.running}
                  placeholder={field === 'key' ? '-----BEGIN PRIVATE KEY-----' : '-----BEGIN CERTIFICATE-----'}
                  onChange={v => setPem(p => ({ ...p, [field]: v }))}
                />
                <FileInput
                  label={`${t('tls.loadFile')} : ${t(LABELS[field])}`}
                  isLabelHidden
                  placeholder={t('tls.loadFile')}
                  value={null}
                  accept=".pem,.crt,.cer,.key,text/plain"
                  maxSize={MAX_PEM_BYTES}
                  isDisabled={importReq.running}
                  onChange={files => void loadFile(field, files)}
                  width={288}
                />
              </VStack>
            ))}
            <HStack gap={4} vAlign="center">
              <Button
                label={t('tls.importSubmit')}
                variant="primary"
                icon={<Icon icon={Upload} />}
                isDisabled={!importValid}
                isLoading={importReq.running}
                onClick={() => setImportOpen(true)}
              />
              <RequestProgress active={importReq.running} label={importReq.label} />
            </HStack>
          </VStack>
        </>
      )}

      <ConfirmDialog
        isOpen={renewOpen}
        onOpenChange={setRenewOpen}
        title={t('tls.renewConfirmTitle')}
        body={t('tls.renewConfirmBody')}
        isLoading={renewReq.running}
        onConfirm={() => void renew()}
      >
        <RequestProgress active={renewReq.running} label={renewReq.label} />
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={importOpen}
        onOpenChange={setImportOpen}
        title={t('tls.importConfirmTitle')}
        body={t('tls.importConfirmBody')}
        isLoading={importReq.running}
        onConfirm={() => void doImport()}
      >
        <RequestProgress active={importReq.running} label={importReq.label} />
      </ConfirmDialog>
    </PageFrame>
  )
}
