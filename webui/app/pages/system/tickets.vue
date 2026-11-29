<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Gestionnaires de tickets (H9, 0.9 chantier B) : celui de chaque forge est
créé d'office et sert par défaut aux projets de cette forge ; les instances
Jira se déclarent ici (adresse HTTPS, jeton chiffré, type de ticket), puis se
choisissent par projet. Activation, vérification, rotation du jeton,
suppression d'une instance Jira inutilisée. Administrateur.
-->

<script setup lang="ts">
const { t, te } = useI18n()
useHead({ title: computed(() => t('tickets.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const session = useSession()

interface Tracker {
  id: string
  kind: 'forgejo' | 'github' | 'gitlab' | 'jira'
  name: string
  base_url: string | null
  forge_name: string | null
  enabled: boolean
  config: { issue_type?: string, locale?: 'fr' | 'en' }
  last_error: string | null
  token: { hint: string, rotated_at: string | null } | null
  projects: number
  open_tickets: number
}
const trackers = ref<Tracker[]>([])
const loading = ref(false)

function message(err: unknown): string {
  const code = gateErrorCode(err)
  return code && te(`errors.${code}`) ? t(`errors.${code}`) : errorMessage(err)
}

async function load() {
  loading.value = true
  try {
    trackers.value = (await api<{ items: Tracker[] }>('/api/tickets/trackers')).items
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}
onMounted(() => {
  if (session.can('admin')) void load()
})

function errorLabel(code: string): string {
  return te(`tickets.errors.${code}`) ? t(`tickets.errors.${code}`) : code
}

const locales = computed(() => [
  { label: t('tickets.localeAuto'), value: 'auto' },
  { label: 'Français', value: 'fr' },
  { label: 'English', value: 'en' },
])

// Ajout ou modification d'une instance Jira (le jeton n'est jamais relu).
const formOpen = ref(false)
const editing = ref<Tracker | null>(null)
const form = reactive({ name: '', base_url: '', token: '', issue_type: '', locale: 'auto' })
const saving = ref(false)
const canSave = computed(() => form.name.trim() !== ''
  && (editing.value ? true : form.base_url.trim().startsWith('https://') && form.token.length >= 8))
function openAdd() {
  editing.value = null
  Object.assign(form, { name: '', base_url: '', token: '', issue_type: '', locale: 'auto' })
  formOpen.value = true
}
function openEdit(tr: Tracker) {
  editing.value = tr
  Object.assign(form, { name: tr.name, base_url: tr.base_url ?? '', token: '', issue_type: tr.config.issue_type ?? '', locale: tr.config.locale ?? 'auto' })
  formOpen.value = true
}
async function save() {
  saving.value = true
  const locale = form.locale === 'auto' ? null : form.locale
  const issueType = form.issue_type.trim() || null
  try {
    if (editing.value) {
      await api(`/api/tickets/trackers/${editing.value.id}`, {
        method: 'PATCH',
        body: { name: form.name.trim(), issue_type: issueType, locale, ...(form.token ? { token: form.token } : {}) },
      })
    }
    else {
      await api('/api/tickets/trackers', {
        method: 'POST',
        body: { kind: 'jira', name: form.name.trim(), base_url: form.base_url.trim(), token: form.token, issue_type: issueType ?? undefined, locale: locale ?? undefined },
      })
    }
    form.token = ''
    formOpen.value = false
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    saving.value = false
  }
}

const checking = ref<string | null>(null)
async function check(tr: Tracker) {
  checking.value = tr.id
  try {
    const r = await api<{ ok: boolean, code: string | null }>(`/api/tickets/trackers/${tr.id}/check`, { method: 'POST' })
    toast.add(r.ok
      ? { title: t('tickets.checkOk', { name: tr.name }), color: 'success' }
      : { title: t('tickets.checkFailed', { name: tr.name, reason: errorLabel(r.code ?? '') }), color: 'error' })
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    checking.value = null
  }
}

const target = ref<Tracker | null>(null)
const toggleOpen = ref(false)
const deleteOpen = ref(false)
const busy = ref(false)
function askToggle(tr: Tracker) {
  target.value = tr
  toggleOpen.value = true
}
function askDelete(tr: Tracker) {
  target.value = tr
  deleteOpen.value = true
}
async function run(fn: () => Promise<unknown>, open: Ref<boolean>) {
  busy.value = true
  try {
    await fn()
    open.value = false
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    busy.value = false
  }
}
const toggle = () => run(() => api(`/api/tickets/trackers/${target.value!.id}`, { method: 'PATCH', body: { enabled: !target.value!.enabled } }), toggleOpen)
const remove = () => run(() => api(`/api/tickets/trackers/${target.value!.id}`, { method: 'DELETE' }), deleteOpen)
</script>

<template>
  <PageShell :title="t('tickets.title')">
    <UAlert
      v-if="!session.can('admin')"
      color="neutral"
      variant="subtle"
      :title="t('common.adminOnly')"
    />
    <template v-else>
      <UCard>
        <template #header>
          <div class="flex flex-wrap items-center justify-between gap-2">
            <p class="text-sm text-muted">
              {{ t('tickets.help') }}
            </p>
            <UButton
              icon="i-lucide-plus"
              :label="t('tickets.addJira')"
              data-testid="tracker-add"
              @click="openAdd"
            />
          </div>
        </template>
        <div
          v-if="loading && !trackers.length"
          class="flex items-center gap-2 text-sm text-muted"
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="animate-spin"
          />
          {{ t('app.loading') }}
        </div>
        <p
          v-else-if="!trackers.length"
          class="text-sm text-muted"
        >
          {{ t('tickets.none') }}
        </p>
        <ul
          v-else
          class="divide-y divide-default text-sm"
        >
          <li
            v-for="tr in trackers"
            :key="tr.id"
            class="flex flex-wrap items-center justify-between gap-2 py-2"
            data-testid="tracker"
          >
            <div class="min-w-0">
              <span class="font-medium">{{ tr.name }}</span>
              <UBadge
                class="ms-2"
                variant="subtle"
                color="neutral"
                :label="t(`tickets.kinds.${tr.kind}`)"
              />
              <UBadge
                class="ms-1"
                variant="subtle"
                :color="tr.enabled ? 'success' : 'neutral'"
                :label="tr.enabled ? t('tickets.enabled') : t('tickets.disabled')"
              />
              <div class="text-xs text-muted">
                {{ tr.kind === 'jira' ? tr.base_url : t('tickets.forgeAuto', { forge: tr.forge_name ?? tr.name }) }}
                · {{ t('tickets.usage', { projects: tr.projects, open: tr.open_tickets }) }}
                <template v-if="tr.token">
                  · {{ t('tickets.tokenHint', { hint: tr.token.hint }) }}
                </template>
              </div>
              <UAlert
                v-if="tr.last_error"
                class="mt-1"
                :color="tr.last_error === 'missing-permission' ? 'warning' : 'error'"
                variant="subtle"
                icon="i-lucide-triangle-alert"
                :title="errorLabel(tr.last_error)"
                data-testid="tracker-error"
              />
            </div>
            <div class="flex flex-wrap gap-1">
              <UButton
                size="xs"
                variant="soft"
                icon="i-lucide-plug-zap"
                :loading="checking === tr.id"
                :label="t('tickets.check')"
                data-testid="tracker-check"
                @click="check(tr)"
              />
              <UButton
                v-if="tr.kind === 'jira'"
                size="xs"
                variant="soft"
                color="neutral"
                icon="i-lucide-pencil"
                :label="t('common.edit')"
                @click="openEdit(tr)"
              />
              <UButton
                size="xs"
                variant="soft"
                :color="tr.enabled ? 'warning' : 'primary'"
                :label="tr.enabled ? t('tickets.disable') : t('tickets.enable')"
                @click="askToggle(tr)"
              />
              <UButton
                v-if="tr.kind === 'jira'"
                size="xs"
                variant="soft"
                color="error"
                icon="i-lucide-trash-2"
                :disabled="tr.projects > 0"
                :label="t('common.delete')"
                @click="askDelete(tr)"
              />
            </div>
          </li>
        </ul>
      </UCard>
    </template>

    <UModal
      v-model:open="formOpen"
      :title="editing ? t('tickets.editJira') : t('tickets.addJira')"
      :dismissible="!saving"
    >
      <template #body>
        <div class="space-y-4">
          <UFormField :label="t('tickets.name')">
            <UInput
              v-model="form.name"
              class="w-full"
              data-testid="tracker-name"
            />
          </UFormField>
          <UFormField
            v-if="!editing"
            :label="t('tickets.baseUrl')"
            :help="t('tickets.baseUrlHelp')"
          >
            <UInput
              v-model="form.base_url"
              placeholder="https://jira.exemple.test"
              class="w-full"
              data-testid="tracker-url"
            />
          </UFormField>
          <UFormField
            :label="t('tickets.token')"
            :help="editing ? t('tickets.tokenKeep') : t('tickets.tokenHelp')"
          >
            <UInput
              v-model="form.token"
              type="password"
              autocomplete="off"
              class="w-full"
              data-testid="tracker-token"
            />
          </UFormField>
          <UFormField
            :label="t('tickets.issueType')"
            :help="t('tickets.issueTypeHelp')"
          >
            <UInput
              v-model="form.issue_type"
              placeholder="Task"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('tickets.locale')">
            <USelect
              v-model="form.locale"
              :items="locales"
              class="w-full"
            />
          </UFormField>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            variant="ghost"
            color="neutral"
            :label="t('common.cancel')"
            :disabled="saving"
            @click="formOpen = false"
          />
          <UButton
            :loading="saving"
            :disabled="!canSave"
            :label="t('common.save')"
            data-testid="tracker-save"
            @click="save"
          />
        </div>
      </template>
    </UModal>

    <ConfirmModal
      v-model:open="toggleOpen"
      :title="target?.enabled ? t('tickets.disableTitle') : t('tickets.enableTitle')"
      :body="t(target?.enabled ? 'tickets.disableBody' : 'tickets.enableBody', { name: target?.name ?? '' })"
      :color="target?.enabled ? 'warning' : 'primary'"
      :loading="busy"
      :confirm-label="target?.enabled ? t('tickets.disable') : t('tickets.enable')"
      @confirm="toggle"
    />
    <ConfirmModal
      v-model:open="deleteOpen"
      :title="t('tickets.deleteTitle')"
      :body="t('tickets.deleteBody', { name: target?.name ?? '' })"
      color="error"
      :loading="busy"
      :confirm-label="t('common.delete')"
      @confirm="remove"
    />
  </PageShell>
</template>
