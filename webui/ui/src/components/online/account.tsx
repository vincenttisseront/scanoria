// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Compte de test d'une application en ligne (1.6.7, T3) : réglé par un
// administrateur. Le mot de passe enregistré n'est jamais relu.

import { useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { useToast } from '@astryxdesign/core/Toast'
import type { TestAccount } from '#shared/online'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { useSession } from '../../lib/session'
import { ConfirmDialog } from '../ConfirmDialog'
import { FormDialog } from '../FormDialog'
import { Panel } from '../Panel'

interface Form { username: string, password: string, login_path: string, marker: string }

export function AccountPanel({ targetId, url, account, onSaved }: { targetId: string, url: string, account: TestAccount | null, onSaved: () => Promise<void> }) {
  const { t } = useI18n()
  const fmt = useFormat()
  const { api, can, errorMessage } = useSession()
  const showToast = useToast()
  const [form, setForm] = useState<Form | null>(null)
  const [removing, setRemoving] = useState(false)
  const [busy, setBusy] = useState(false)
  const path = `/api/applications/${encodeURIComponent(targetId)}/account`
  const set = (part: Partial<Form>) => setForm(f => f && { ...f, ...part })
  const keepsPassword = account !== null && form?.username === account.username
  const valid = form !== null && form.username !== '' && /^\/(?!\/)[!-~]*$/.test(form.login_path) && form.marker.trim().length >= 3 && (keepsPassword || form.password !== '')

  async function send(done: string, request: () => Promise<unknown>) {
    setBusy(true)
    try {
      await request()
      setForm(null)
      setRemoving(false)
      showToast({ body: t(done) })
      await onSaved()
    }
    catch (err) {
      showToast({ type: 'error', body: errorMessage(err) })
    }
    finally {
      setBusy(false)
    }
  }
  const save = () => form && send('online.accountSaved', () => {
    const { password, ...rest } = form
    return api(path, { method: 'PUT', body: password ? { ...rest, password } : rest })
  })

  return (
    <Panel
      title={t('online.accountTitle')}
      help={t('online.accountHelp')}
      testId="account"
      actions={can('admin') && (
        <>
          {account && <Button label={t('online.accountRemove')} size="sm" variant="ghost" onClick={() => setRemoving(true)} />}
          <Button
            label={t(account ? 'online.accountEdit' : 'online.accountAdd')}
            size="sm"
            variant="ghost"
            onClick={() => setForm({ username: account?.username ?? '', password: '', login_path: account?.login_path ?? '/', marker: account?.marker ?? '' })}
          />
        </>
      )}
    >
      {account
        ? (
            <MetadataList columns="multi">
              {account.username !== null && <MetadataListItem label={t('online.accountUser')}>{account.username}</MetadataListItem>}
              <MetadataListItem label={t('online.accountPath')}><Text wordBreak="break-all">{account.login_path}</Text></MetadataListItem>
              <MetadataListItem label={t('online.accountMarker')}>{account.marker}</MetadataListItem>
              <MetadataListItem label={t('online.accountUpdated')}>{fmt.date(account.updated_at)}</MetadataListItem>
            </MetadataList>
          )
        : <Text as="p" display="block" color="secondary">{t('online.accountNone')}</Text>}
      <FormDialog
        isOpen={form !== null}
        onOpenChange={open => !open && setForm(null)}
        title={t('online.accountDialog')}
        submitLabel={t('common.save')}
        isLoading={busy}
        isSubmitDisabled={!valid}
        onSubmit={() => void save()}
        testId="account-dialog"
      >
        <Text type="supporting" color="secondary">{t('online.accountRights')}</Text>
        {url.startsWith('http://') && <Banner status="warning" title={t('online.accountHttp')} collapsible={false} />}
        <TextInput label={t('online.accountUser')} isRequired autoComplete="off" value={form?.username ?? ''} onChange={v => set({ username: v })} />
        <TextInput
          label={t('online.accountPassword')}
          type="password"
          autoComplete="new-password"
          isRequired={!keepsPassword}
          description={keepsPassword ? t('online.accountPasswordKept') : undefined}
          value={form?.password ?? ''}
          onChange={v => set({ password: v })}
        />
        <TextInput label={t('online.accountPath')} description={t('online.accountPathHelp')} isRequired value={form?.login_path ?? ''} onChange={v => set({ login_path: v })} />
        <TextInput label={t('online.accountMarker')} description={t('online.accountMarkerHelp')} isRequired value={form?.marker ?? ''} onChange={v => set({ marker: v })} />
      </FormDialog>
      <ConfirmDialog
        isOpen={removing}
        onOpenChange={setRemoving}
        title={t('online.accountRemoveTitle')}
        body={t('online.accountRemoveBody')}
        confirmLabel={t('online.accountRemove')}
        isLoading={busy}
        onConfirm={() => void send('online.accountRemoved', () => api(path, { method: 'DELETE' }))}
      />
    </Panel>
  )
}
