// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Gestion des utilisateurs locaux (administrateurs) : création, modification,
// réinitialisation du mot de passe, suppression confirmée.

import { useCallback, useEffect, useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { MoreMenu } from '@astryxdesign/core/MoreMenu'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Switch } from '@astryxdesign/core/Switch'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { KeyRound, Pencil, Trash2, UserPlus } from 'lucide-react'
import { ROLES, passwordSchema, userCreateSchema, type Role } from '#shared/schemas'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { FormDialog } from '../components/FormDialog'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { PageFrame } from '../shell/PageFrame'

type Locale = 'fr' | 'en'
type Kind = 'human' | 'agent' | 'bot'

export type UserRow = {
  id: string
  username: string
  display_name: string | null
  email: string | null
  role: Role
  locale: Locale
  is_active: boolean
  kind?: Kind
  must_change_password: boolean
  locked_until: string | null
  last_login_at: string | null
}

const LOCALE_OPTIONS = [{ value: 'fr', label: 'Français' }, { value: 'en', label: 'English' }]
const EMPTY_CREATE = { username: '', display_name: '', email: '', role: 'viewer' as Role, locale: 'fr' as Locale, password: '' }

export function createBody(f: typeof EMPTY_CREATE) {
  return {
    username: f.username.trim(),
    display_name: f.display_name.trim() || null,
    email: f.email.trim() || null,
    role: f.role,
    locale: f.locale,
    password: f.password,
  }
}

export default function UsersPage() {
  const { t } = useI18n()
  const session = useSession()
  const { api, errorMessage } = session
  const fmt = useFormat()
  const showToast = useToast()
  const [users, setUsers] = useState<UserRow[]>([])
  const [loadError, setLoadError] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setUsers((await api<{ items: UserRow[] }>('/api/users')).items)
      setLoadError('')
    }
    catch (err) {
      setLoadError(errorMessage(err))
    }
    finally {
      setLoading(false)
    }
  }, [api, errorMessage])
  useEffect(() => {
    void load()
  }, [load])

  /** Appel d'écriture : notification, rechargement de la liste ; vrai si réussi. */
  async function write(call: () => Promise<unknown>, done: string): Promise<boolean> {
    try {
      await call()
      showToast({ body: t(done) })
      await load()
      return true
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
      return false
    }
  }

  const roleOptions = ROLES.map(r => ({ value: r, label: t(`roles.${r}`) }))
  const kindOptions = (['human', 'agent', 'bot'] as const).map(k => ({ value: k, label: t(`triage.userKind.${k}`) }))

  // --- Création ---
  const [createOpen, setCreateOpen] = useState(false)
  const [createForm, setCreateForm] = useState(EMPTY_CREATE)
  const [creating, setCreating] = useState(false)
  const createValid = userCreateSchema.safeParse(createBody(createForm)).success
  async function create() {
    setCreating(true)
    const ok = await write(() => api('/api/users', { method: 'POST', body: createBody(createForm) }), 'users.created')
    setCreating(false)
    setCreateForm(f => ({ ...f, password: '' }))
    if (ok) setCreateOpen(false)
  }

  // --- Modification ---
  const [editing, setEditing] = useState<UserRow | null>(null)
  const [editForm, setEditForm] = useState({ display_name: '', email: '', role: 'viewer' as Role, locale: 'fr' as Locale, is_active: true, kind: 'human' as Kind })
  const [saving, setSaving] = useState(false)
  function openEdit(u: UserRow) {
    setEditForm({ display_name: u.display_name ?? '', email: u.email ?? '', role: u.role, locale: u.locale, is_active: u.is_active, kind: u.kind ?? 'human' })
    setEditing(u)
  }
  async function saveEdit() {
    if (!editing) return
    setSaving(true)
    const ok = await write(() => api(`/api/users/${encodeURIComponent(editing.id)}`, {
      method: 'PATCH',
      body: {
        display_name: editForm.display_name.trim() || null,
        email: editForm.email.trim() || null,
        role: editForm.role,
        locale: editForm.locale,
        is_active: editForm.is_active,
        kind: editForm.kind,
      },
    }), 'users.updated')
    setSaving(false)
    if (ok) setEditing(null)
  }

  // --- Mot de passe ---
  const [resetUser, setResetUser] = useState<UserRow | null>(null)
  const [resetForm, setResetForm] = useState({ password: '', must_change_password: true })
  const [resetting, setResetting] = useState(false)
  const resetValid = passwordSchema.safeParse(resetForm.password).success
  async function doReset() {
    if (!resetUser) return
    setResetting(true)
    const ok = await write(() => api(`/api/users/${encodeURIComponent(resetUser.id)}/password`, { method: 'POST', body: resetForm }), 'users.passwordReset')
    setResetting(false)
    setResetForm(f => ({ ...f, password: '' }))
    if (ok) setResetUser(null)
  }

  // --- Suppression ---
  const [deleteUser, setDeleteUser] = useState<UserRow | null>(null)
  const [deleting, setDeleting] = useState(false)
  async function doDelete() {
    if (!deleteUser) return
    setDeleting(true)
    const ok = await write(() => api(`/api/users/${encodeURIComponent(deleteUser.id)}`, { method: 'DELETE' }), 'users.deleted')
    setDeleting(false)
    if (ok) setDeleteUser(null)
  }

  const columns: TableColumn<UserRow>[] = [
    {
      key: 'username',
      header: t('users.username'),
      renderCell: u => (
        <VStack gap={0}>
          <Text weight="medium">{u.username}</Text>
          {u.display_name && <Text type="supporting" color="secondary">{u.display_name}</Text>}
        </VStack>
      ),
    },
    { key: 'role', header: t('users.role'), renderCell: u => <Text>{t(`roles.${u.role}`)}</Text> },
    {
      key: 'is_active',
      header: t('users.active'),
      renderCell: u => (
        <HStack gap={1} wrap="wrap">
          <Badge variant={u.is_active ? 'success' : 'neutral'} label={u.is_active ? t('common.yes') : t('common.no')} />
          {u.locked_until && Date.parse(u.locked_until) > Date.now() && <Badge variant="warning" label={t('users.locked', { date: fmt.date(u.locked_until) })} />}
          {u.must_change_password && <Badge variant="info" label={t('users.mustChange')} />}
        </HStack>
      ),
    },
    { key: 'last_login_at', header: t('users.lastLogin'), renderCell: u => <Text>{fmt.date(u.last_login_at)}</Text> },
    {
      key: 'actions',
      header: t('common.actions'),
      align: 'end',
      renderCell: u => (
        <MoreMenu
          label={`${t('common.actions')} : ${u.username}`}
          alignment="end"
          items={[
            { label: t('common.edit'), icon: Pencil, onClick: () => openEdit(u) },
            {
              label: t('users.resetPassword'),
              icon: KeyRound,
              onClick: () => {
                setResetForm({ password: '', must_change_password: true })
                setResetUser(u)
              },
            },
            { type: 'divider' },
            { label: t('common.delete'), icon: Trash2, variant: 'destructive', isDisabled: Number(u.id) === session.state.user?.id, onClick: () => setDeleteUser(u) },
          ]}
        />
      ),
    },
  ]

  return (
    <PageFrame
      title={t('users.title')}
      actions={(
        <Button
          label={t('users.create')}
          variant="primary"
          icon={<Icon icon={UserPlus} />}
          onClick={() => {
            setCreateForm(EMPTY_CREATE)
            setCreateOpen(true)
          }}
        />
      )}
    >
      {loadError && <Banner status="error" collapsible={false} title={loadError} />}
      <Panel>
        <Table data={users} columns={columns} idKey="id" emptyState={loading ? <Spinner label={t('app.loading')} /> : <EmptyState title={t('common.none')} isCompact />} />
      </Panel>

      <FormDialog
        isOpen={createOpen}
        onOpenChange={setCreateOpen}
        title={t('users.createTitle')}
        submitLabel={t('common.create')}
        isLoading={creating}
        isSubmitDisabled={!createValid}
        onSubmit={() => void create()}
        testId="create-dialog"
      >
        <TextInput label={t('users.username')} description={t('users.usernameHelp')} isRequired autoComplete="off" value={createForm.username} onChange={v => setCreateForm(f => ({ ...f, username: v }))} />
        <TextInput label={t('users.displayName')} value={createForm.display_name} onChange={v => setCreateForm(f => ({ ...f, display_name: v }))} />
        <TextInput label={t('users.email')} type="email" placeholder="nom@exemple.test" value={createForm.email} onChange={v => setCreateForm(f => ({ ...f, email: v }))} />
        <HStack gap={4}>
          <Selector label={t('users.role')} value={createForm.role} options={roleOptions} onChange={v => v && setCreateForm(f => ({ ...f, role: v as Role }))} />
          <Selector label={t('users.locale')} value={createForm.locale} options={LOCALE_OPTIONS} onChange={v => v && setCreateForm(f => ({ ...f, locale: v as Locale }))} />
        </HStack>
        <TextInput label={t('users.initialPassword')} type="password" isRequired autoComplete="new-password" value={createForm.password} onChange={v => setCreateForm(f => ({ ...f, password: v }))} />
      </FormDialog>

      <FormDialog
        isOpen={editing !== null}
        onOpenChange={open => !open && setEditing(null)}
        title={t('users.editTitle', { username: editing?.username ?? '' })}
        submitLabel={t('common.save')}
        isLoading={saving}
        onSubmit={() => void saveEdit()}
        testId="edit-dialog"
      >
        <TextInput label={t('users.displayName')} value={editForm.display_name} onChange={v => setEditForm(f => ({ ...f, display_name: v }))} />
        <TextInput label={t('users.email')} type="email" value={editForm.email} onChange={v => setEditForm(f => ({ ...f, email: v }))} />
        <HStack gap={4}>
          <Selector label={t('users.role')} value={editForm.role} options={roleOptions} onChange={v => v && setEditForm(f => ({ ...f, role: v as Role }))} />
          <Selector label={t('users.locale')} value={editForm.locale} options={LOCALE_OPTIONS} onChange={v => v && setEditForm(f => ({ ...f, locale: v as Locale }))} />
        </HStack>
        <Switch label={t('users.active')} value={editForm.is_active} onChange={v => setEditForm(f => ({ ...f, is_active: v }))} />
        <Selector label={t('triage.userKind.label')} description={t('triage.userKind.help')} value={editForm.kind} options={kindOptions} width={240} onChange={v => v && setEditForm(f => ({ ...f, kind: v as Kind }))} />
      </FormDialog>

      <FormDialog
        isOpen={resetUser !== null}
        onOpenChange={open => !open && setResetUser(null)}
        title={t('users.resetTitle', { username: resetUser?.username ?? '' })}
        submitLabel={t('common.save')}
        isLoading={resetting}
        isSubmitDisabled={!resetValid}
        onSubmit={() => void doReset()}
        testId="reset-dialog"
      >
        <TextInput label={t('account.newPassword')} type="password" autoComplete="new-password" value={resetForm.password} onChange={v => setResetForm(f => ({ ...f, password: v }))} />
        <CheckboxInput label={t('users.resetMustChange')} value={resetForm.must_change_password} onChange={v => setResetForm(f => ({ ...f, must_change_password: v }))} />
      </FormDialog>

      <ConfirmDialog
        isOpen={deleteUser !== null}
        onOpenChange={open => !open && setDeleteUser(null)}
        title={t('users.deleteTitle', { username: deleteUser?.username ?? '' })}
        body={t('users.deleteBody')}
        confirmLabel={t('common.delete')}
        isDestructive
        isLoading={deleting}
        onConfirm={() => void doDelete()}
      />
    </PageFrame>
  )
}
