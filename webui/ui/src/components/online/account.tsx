// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Comptes de test d'une application en ligne : le premier (1.6.2, T3), et le
// second, qui sert à comparer les droits (1.6.15, T6). Réglés par un administrateur. Le mot de passe enregistré n'est jamais relu.

import { useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Selector } from '@astryxdesign/core/Selector'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { useToast } from '@astryxdesign/core/Toast'
import { ACCOUNT_RIGHTS, type AccountRights, type SecondAccount, type TestAccount } from '#shared/online'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { useSession } from '../../lib/session'
import { ConfirmDialog } from '../ConfirmDialog'
import { FormDialog } from '../FormDialog'
import { Panel } from '../Panel'

interface Form { username: string, password: string, login_path: string, marker: string, rights: AccountRights }
interface Props { targetId: string, url: string, onSaved: () => Promise<void> }
/** second : ce panneau règle le second compte ; first est alors le premier, dont il dépend. */
type AccountProps = Props & ({ second?: false, account: TestAccount | null } | { second: true, account: SecondAccount | null, first: TestAccount | null })

export function AccountPanel(props: AccountProps) {
  const { targetId, url, account, onSaved } = props
  const second = props.second === true
  const first = props.second ? props.first : null
  const { t } = useI18n()
  const fmt = useFormat()
  const { api, can, errorMessage } = useSession()
  const showToast = useToast()
  const [form, setForm] = useState<Form | null>(null)
  const [removing, setRemoving] = useState(false)
  const [busy, setBusy] = useState(false)
  const path = `/api/applications/${encodeURIComponent(targetId)}/${second ? 'second-account' : 'account'}`
  const set = (part: Partial<Form>) => setForm(f => f && { ...f, ...part })
  const keepsPassword = account !== null && form?.username === account.username
  const sameUser = second && form !== null && form.username !== '' && form.username === first?.username
  const valid = form !== null && !sameUser && form.username !== '' && /^\/(?!\/)[!-~]*$/.test(form.login_path) && form.marker.trim().length >= 3 && (keepsPassword || form.password !== '')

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
    const { password, rights, ...rest } = form
    return api(path, { method: 'PUT', body: { ...rest, ...(password ? { password } : {}), ...(second ? { rights } : {}) } })
  })

  return (
    <Panel
      title={t(second ? 'online.account2Title' : 'online.accountTitle')}
      help={t(second ? 'online.account2Help' : 'online.accountHelp')}
      testId={second ? 'second-account' : 'account'}
      actions={can('admin') && (!second || first !== null) && (
        <>
          {account && <Button label={t('online.accountRemove')} size="sm" variant="ghost" onClick={() => setRemoving(true)} />}
          <Button
            label={t(account ? 'online.accountEdit' : 'online.accountAdd')}
            size="sm"
            variant="ghost"
            onClick={() => setForm({ username: account?.username ?? '', password: '', login_path: (account ?? first)?.login_path ?? '/', marker: account?.marker ?? '', rights: props.second && props.account ? props.account.rights : 'lower' })}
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
              {props.second && props.account && <MetadataListItem label={t('online.account2Rights')}>{t(`online.accountRightsOf.${props.account.rights}`)}</MetadataListItem>}
              <MetadataListItem label={t('online.accountUpdated')}>{fmt.date(account.updated_at)}</MetadataListItem>
            </MetadataList>
          )
        : <Text as="p" display="block" color="secondary">{t(!second ? 'online.accountNone' : first ? 'online.account2None' : 'online.account2First')}</Text>}
      <FormDialog
        isOpen={form !== null}
        onOpenChange={open => !open && setForm(null)}
        title={t(second ? 'online.account2Title' : 'online.accountDialog')}
        submitLabel={t('common.save')}
        isLoading={busy}
        isSubmitDisabled={!valid}
        onSubmit={() => void save()}
        testId={second ? 'second-account-dialog' : 'account-dialog'}
      >
        <Text type="supporting" color="secondary">{t('online.accountRights')}</Text>
        {url.startsWith('http://') && <Banner status="warning" title={t('online.accountHttp')} collapsible={false} />}
        <TextInput label={t('online.accountUser')} isRequired autoComplete="off" status={sameUser ? { type: 'error', message: t('online.account2Same') } : undefined} value={form?.username ?? ''} onChange={v => set({ username: v })} />
        <TextInput
          label={t('online.accountPassword')}
          type="password"
          autoComplete="new-password"
          isRequired={!keepsPassword}
          description={keepsPassword ? t('online.accountPasswordKept') : undefined}
          value={form?.password ?? ''}
          onChange={v => set({ password: v })}
        />
        {second && (
          <Selector
            label={t('online.account2Rights')}
            options={ACCOUNT_RIGHTS.map(v => ({ value: v, label: t(`online.accountRightsOf.${v}`) }))}
            value={form?.rights ?? 'lower'}
            onChange={v => set({ rights: v === 'same' ? 'same' : 'lower' })}
          />
        )}
        <TextInput label={t('online.accountPath')} description={t('online.accountPathHelp')} isRequired value={form?.login_path ?? ''} onChange={v => set({ login_path: v })} />
        <TextInput label={t('online.accountMarker')} description={t('online.accountMarkerHelp')} isRequired value={form?.marker ?? ''} onChange={v => set({ marker: v })} />
      </FormDialog>
      <ConfirmDialog
        isOpen={removing}
        onOpenChange={setRemoving}
        title={t('online.accountRemoveTitle')}
        body={t(second ? 'online.account2RemoveBody' : 'online.accountRemoveBody')}
        confirmLabel={t('online.accountRemove')}
        isLoading={busy}
        onConfirm={() => void send('online.accountRemoved', () => api(path, { method: 'DELETE' }))}
      />
    </Panel>
  )
}
