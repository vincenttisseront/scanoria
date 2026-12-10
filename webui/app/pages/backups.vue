<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Sauvegardes globales (1.0, chantier C, CLAUDE.md § 10) : clé de chiffrement,
destinations, historique, essais de restauration. Administrateurs seulement ;
chaque action déposée chez le service système affiche un indicateur
d'attente, et la restauration passe par une modale de confirmation.
-->

<script setup lang="ts">
import { RESTORE_TEST_DAYS, type BackupDestination, type BackupOverview, type BackupRun } from '#shared/backups'
import type { SavedDestination } from '~/components/backup/DestinationModal.vue'

definePageMeta({ role: 'admin' })

const { t, te } = useI18n()
useHead({ title: computed(() => t('backup.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const fmt = useFormat()

const data = ref<BackupOverview | null>(null)
const loading = ref(false)
const loadError = ref('')
const busy = ref<string | null>(null)

function message(err: unknown): string {
  const d = (err as { data?: { data?: { reason?: unknown, code?: unknown } } })?.data?.data
  if (typeof d?.reason === 'string' && te(`backup.reasons.${d.reason}`)) return t(`backup.reasons.${d.reason}`)
  if (typeof d?.code === 'string' && te(`errors.${d.code}`)) return t(`errors.${d.code}`)
  return errorMessage(err)
}

async function load() {
  loading.value = true
  try {
    data.value = await api<BackupOverview>('/api/backups')
    loadError.value = ''
  }
  catch (err) {
    loadError.value = message(err)
  }
  finally {
    loading.value = false
  }
}

const active = (s?: string | null) => !!s && ['pending', 'running'].includes(s)
const destBusy = (d: BackupDestination) => active(d.request?.status) || runs.value.some(r => r.destination_id === d.id && active(r.status))
const runBusy = (r: BackupRun) => active(r.status) || active(r.request?.status)
const runs = computed(() => data.value?.runs ?? [])
const destinations = computed(() => data.value?.destinations ?? [])

// Suivi tant qu'une opération est en cours chez le service système.
let timer: ReturnType<typeof setInterval> | null = null
const pending = computed(() => destinations.value.some(d => active(d.request?.status)) || runs.value.some(runBusy))
watch(pending, (p) => {
  if (p && !timer) timer = setInterval(() => void load(), 3000)
  if (!p && timer) {
    clearInterval(timer)
    timer = null
  }
})
onMounted(() => void load())
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
})

async function act(key: string, url: string, body: Record<string, unknown> | undefined, done: string, method: 'POST' | 'DELETE' = 'POST'): Promise<boolean> {
  busy.value = key
  try {
    await api(url, { method, ...(body ? { body } : {}) })
    toast.add({ title: t(done), color: 'info', icon: 'i-lucide-send' })
    await load()
    return true
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error', icon: 'i-lucide-circle-x' })
    return false
  }
  finally {
    busy.value = null
  }
}

// Clé
const keyMode = ref<'shown' | 'confirm' | 'import'>('confirm')
const keyOpen = ref(false)
const keyValue = ref<string | null>(null)
const keyFingerprint = ref<string | null>(null)
function showKey(value: string, fingerprint: string) {
  keyValue.value = value
  keyFingerprint.value = fingerprint
  keyMode.value = 'shown'
  keyOpen.value = true
}
function askKey(mode: 'confirm' | 'import') {
  keyValue.value = null
  keyMode.value = mode
  keyOpen.value = true
}
async function generateKey() {
  busy.value = 'key'
  try {
    const out = await api<{ value: string, key: { fingerprint: string } }>('/api/backups/key', { method: 'POST', body: { mode: 'generate' } })
    showKey(out.value, out.key.fingerprint)
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    busy.value = null
  }
}
// Appliance sauvegardée en externe (VM) : remplace l'alerte « non sauvegardée ».
async function setExternal(value: boolean) {
  busy.value = 'external'
  try {
    await api('/api/backups/settings', { method: 'PUT', body: { external: value } })
    toast.add({ title: t('backup.external.saved'), color: 'success' })
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
    busy.value = null
    return
  }
  // Rechargement séparé : son échec s'affiche déjà dans la page (loadError).
  try {
    await load()
  }
  finally {
    busy.value = null
  }
}
function clearKey() {
  keyValue.value = null
}

// Destinations
const destOpen = ref(false)
const destEdit = ref<BackupDestination | null>(null)
function askDestination(d: BackupDestination | null) {
  destEdit.value = d
  destOpen.value = true
}
async function onSaved(out: SavedDestination) {
  toast.add({ title: t('backup.destinations.saved'), color: 'success' })
  if (out.key) showKey(out.key.value, out.key.fingerprint)
  await load()
}
const removeTarget = ref<BackupDestination | null>(null)
const removeOpen = ref(false)
function askRemove(d: BackupDestination) {
  removeTarget.value = d
  removeOpen.value = true
}
async function confirmRemove() {
  const d = removeTarget.value
  if (d && await act(`remove:${d.id}`, `/api/backups/destinations/${encodeURIComponent(d.id)}`, undefined, 'backup.destinations.removed', 'DELETE')) removeOpen.value = false
}

// Restauration
const restoreRun = ref<BackupRun | null>(null)
const restoreOpen = ref(false)
function askRestore(r: BackupRun) {
  restoreRun.value = r
  restoreOpen.value = true
}
async function confirmRestore() {
  const r = restoreRun.value
  if (r && await act(`restore:${r.id}`, `/api/backups/runs/${encodeURIComponent(r.id)}/restore`, { confirm: true }, 'backup.runs.restoreRequested')) restoreOpen.value = false
}

function summary(d: BackupDestination): string {
  const c = d.config
  if (d.kind === 'smb') return `//${c.host}/${c.share}${c.path ? `/${c.path}` : ''}`
  if (d.kind === 'nfs') return `${c.host}:${c.export}${c.path ? `/${c.path}` : ''}`
  if (d.kind === 's3') return `${c.endpoint}/${c.bucket}/${c.prefix ?? ''}`
  return '/var/lib/scanoria/backups'
}
function size(n: number | null): string {
  if (n === null) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toLocaleString(undefined, { maximumFractionDigits: 1 })} ${units[i]}`
}
type Color = 'success' | 'warning' | 'error' | 'neutral' | 'info'
function statusColor(s: BackupRun['status']): Color {
  if (s === 'succeeded') return 'success'
  if (s === 'failed') return 'error'
  return 'info'
}
function codeText(code: string | null | undefined): string | null {
  if (!code || code === 'OK') return null
  return te(`backup.codes.${code}`) ? t(`backup.codes.${code}`) : code
}
function runError(r: BackupRun): string | null {
  const code = /^(E_[A-Z0-9_]+)/.exec(r.error ?? '')?.[1]
  return code ? codeText(code) : r.error
}
const healthTitle = computed(() => {
  const h = data.value?.health
  if (!h) return ''
  if (h.state === 'failed') return t('backup.health.failed', { list: h.failed.join(', ') })
  return t(`backup.health.${h.state}`, { days: RESTORE_TEST_DAYS })
})
</script>

<template>
  <PageShell :title="t('backup.title')">
    <template #actions>
      <UButton
        icon="i-lucide-refresh-cw"
        color="neutral"
        variant="ghost"
        :loading="loading"
        :aria-label="t('backup.refresh')"
        @click="load"
      />
      <UButton
        v-if="data?.key.state === 'confirmed' && destinations.some(d => d.enabled)"
        icon="i-lucide-hard-drive-download"
        color="neutral"
        variant="outline"
        :loading="busy === 'run:all'"
        :disabled="destinations.some(destBusy)"
        :label="t('backup.backupNow')"
        data-backup-now
        @click="act('run:all', '/api/backups/runs', {}, 'backup.started')"
      />
      <UButton
        icon="i-lucide-plus"
        :label="t('backup.addDestination')"
        data-backup-add
        @click="askDestination(null)"
      />
    </template>

    <p class="text-sm text-muted">
      {{ t('backup.help', { time: data?.schedule.time ?? '01:15', days: RESTORE_TEST_DAYS }) }}
    </p>
    <UAlert
      v-if="loadError"
      color="error"
      variant="subtle"
      :title="loadError"
    />
    <div
      v-if="loading && !data"
      class="flex items-center gap-2 text-sm text-muted"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="animate-spin"
      />
      {{ t('backup.loading') }}
    </div>

    <template v-if="data">
      <UAlert
        :color="data.health.state === 'ok' ? 'success' : data.health.state === 'external' ? 'neutral' : data.health.state === 'failed' ? 'error' : 'warning'"
        variant="subtle"
        :icon="data.health.state === 'ok' ? 'i-lucide-circle-check' : data.health.state === 'external' ? 'i-lucide-server' : 'i-lucide-triangle-alert'"
        :title="healthTitle"
        :data-backup-health="data.health.state"
      >
        <template #description>
          <p class="text-xs">
            {{ t('backup.health.lastSuccess', { date: fmt.date(data.health.last_success_at) }) }}
            ·
            {{ t('backup.health.lastTest', { date: fmt.date(data.health.last_restore_test_at) }) }}
          </p>
        </template>
      </UAlert>

      <UCard data-backup-external-card>
        <template #header>
          <h2 class="font-semibold">
            {{ t('backup.external.title') }}
          </h2>
        </template>
        <div class="space-y-2 text-sm">
          <div class="flex items-center gap-2">
            <UCheckbox
              :model-value="data.settings.external"
              :label="t('backup.external.label')"
              :disabled="busy === 'external'"
              data-backup-external
              @update:model-value="(v: boolean | 'indeterminate') => setExternal(v === true)"
            />
            <UIcon
              v-if="busy === 'external'"
              name="i-lucide-loader-circle"
              class="animate-spin text-muted"
              data-backup-external-busy
            />
          </div>
          <p class="text-muted">
            {{ t('backup.external.help') }}
          </p>
        </div>
      </UCard>

      <UCard data-backup-key-card>
        <template #header>
          <h2 class="font-semibold">
            {{ t('backup.key.title') }}
          </h2>
        </template>
        <div class="space-y-2 text-sm">
          <p class="text-muted">
            {{ t('backup.key.help') }}
          </p>
          <p :data-backup-key-state="data.key.state">
            <UBadge
              :color="data.key.state === 'confirmed' ? 'success' : 'warning'"
              variant="subtle"
              :label="t(`backup.key.${data.key.state}`)"
            />
          </p>
          <p
            v-if="data.key.fingerprint"
            class="font-mono text-xs"
          >
            {{ t('backup.key.fingerprint', { fp: fmt.fingerprint(data.key.fingerprint) }) }}
            <span
              v-if="data.key.created_at"
              class="text-muted"
            > · {{ t('backup.key.created', { date: fmt.date(data.key.created_at) }) }}</span>
          </p>
          <div
            v-if="data.key.state !== 'confirmed'"
            class="flex flex-wrap gap-2"
          >
            <UButton
              v-if="data.key.state === 'pending'"
              size="sm"
              icon="i-lucide-key-round"
              :label="t('backup.key.confirm')"
              data-backup-key-confirm
              @click="askKey('confirm')"
            />
            <UButton
              size="sm"
              color="neutral"
              variant="outline"
              icon="i-lucide-sparkles"
              :loading="busy === 'key'"
              :label="data.key.state === 'pending' ? t('backup.key.regenerate') : t('backup.key.generate')"
              data-backup-key-generate
              @click="generateKey"
            />
            <UButton
              size="sm"
              color="neutral"
              variant="ghost"
              icon="i-lucide-import"
              :label="t('backup.key.import')"
              data-backup-key-import-open
              @click="askKey('import')"
            />
          </div>
        </div>
      </UCard>

      <UCard>
        <template #header>
          <h2 class="font-semibold">
            {{ t('backup.destinations.title') }}
          </h2>
        </template>
        <p
          v-if="!destinations.length"
          class="text-sm text-muted"
          data-backup-no-destination
        >
          {{ t('backup.destinations.none') }}
        </p>
        <ul
          v-else
          class="divide-y divide-default text-sm"
        >
          <li
            v-for="d in destinations"
            :key="d.id"
            class="space-y-2 py-3"
            data-backup-destination
          >
            <div class="flex flex-wrap items-start justify-between gap-2">
              <div class="space-y-1">
                <p class="flex flex-wrap items-center gap-2">
                  <span class="font-semibold">{{ d.name }}</span>
                  <UBadge
                    color="neutral"
                    variant="subtle"
                    :label="t(`backup.kinds.${d.kind}`)"
                  />
                  <UBadge
                    v-if="!d.enabled"
                    color="neutral"
                    variant="outline"
                    :label="t('backup.destinations.disabled')"
                  />
                </p>
                <p class="font-mono text-xs break-all text-muted">
                  {{ summary(d) }}
                </p>
                <p
                  v-if="d.credential"
                  class="text-xs text-muted"
                >
                  {{ t('backup.destinations.credential', { user: d.credential.username ?? '—', hint: d.credential.hint }) }}
                </p>
                <p class="text-xs text-muted">
                  {{ t('backup.destinations.retention', { count: d.retention_count, days: d.retention_days }) }}
                </p>
                <p class="text-xs">
                  <span v-if="d.last_test_at && !d.last_error">{{ t('backup.destinations.testOk') }} · {{ t('backup.destinations.lastTest', { date: fmt.date(d.last_test_at) }) }}</span>
                  <span
                    v-else-if="!d.last_test_at"
                    class="text-muted"
                  >{{ t('backup.destinations.untested') }}</span>
                </p>
                <UAlert
                  v-if="d.last_error"
                  color="error"
                  variant="subtle"
                  :title="codeText(/^(E_[A-Z0-9_]+)/.exec(d.last_error)?.[1]) ?? d.last_error"
                  :description="d.last_error"
                  data-backup-destination-error
                />
                <p class="text-xs text-muted">
                  {{ t('backup.destinations.lastSuccess', { date: fmt.date(d.last_success_at) }) }}
                  ·
                  <span v-if="d.last_restore_test_at">{{ t('backup.destinations.lastRestoreTest', { date: fmt.date(d.last_restore_test_at) }) }}</span>
                  <span v-else>{{ t('backup.destinations.neverTested') }}</span>
                </p>
              </div>
              <div class="flex flex-wrap gap-2">
                <UButton
                  size="sm"
                  color="neutral"
                  variant="outline"
                  icon="i-lucide-plug-zap"
                  :loading="busy === `test:${d.id}` || active(d.request?.status)"
                  :disabled="destBusy(d)"
                  :label="t('backup.destinations.test')"
                  data-backup-test
                  @click="act(`test:${d.id}`, `/api/backups/destinations/${encodeURIComponent(d.id)}/test`, undefined, 'backup.destinations.testRequested')"
                />
                <UButton
                  v-if="data.key.state === 'confirmed' && d.enabled"
                  size="sm"
                  color="neutral"
                  variant="outline"
                  icon="i-lucide-hard-drive-download"
                  :loading="busy === `run:${d.id}`"
                  :disabled="destBusy(d)"
                  :label="t('backup.destinations.backup')"
                  data-backup-run
                  @click="act(`run:${d.id}`, '/api/backups/runs', { destination_id: d.id }, 'backup.started')"
                />
                <UButton
                  size="sm"
                  color="neutral"
                  variant="ghost"
                  icon="i-lucide-pencil"
                  :disabled="destBusy(d)"
                  :label="t('backup.destinations.edit')"
                  @click="askDestination(d)"
                />
                <UButton
                  size="sm"
                  color="error"
                  variant="ghost"
                  icon="i-lucide-trash-2"
                  :disabled="destBusy(d)"
                  :label="t('backup.destinations.remove')"
                  data-backup-remove
                  @click="askRemove(d)"
                />
              </div>
            </div>
            <RequestProgress
              :active="active(d.request?.status)"
              :label="t('backup.destinations.testing')"
            />
          </li>
        </ul>
      </UCard>

      <UCard>
        <template #header>
          <h2 class="font-semibold">
            {{ t('backup.runs.title') }}
          </h2>
        </template>
        <p
          v-if="!runs.length"
          class="text-sm text-muted"
        >
          {{ t('backup.runs.none') }}
        </p>
        <div
          v-else
          class="overflow-x-auto"
        >
          <table class="w-full text-sm">
            <thead class="text-left text-xs text-muted">
              <tr>
                <th class="py-1 pr-3">
                  {{ t('backup.runs.date') }}
                </th>
                <th class="py-1 pr-3">
                  {{ t('backup.runs.destination') }}
                </th>
                <th class="py-1 pr-3">
                  {{ t('backup.runs.trigger') }}
                </th>
                <th class="py-1 pr-3">
                  {{ t('backup.runs.status') }}
                </th>
                <th class="py-1 pr-3">
                  {{ t('backup.runs.size') }}
                </th>
                <th class="py-1 pr-3">
                  {{ t('backup.runs.restoreTest') }}
                </th>
                <th />
              </tr>
            </thead>
            <tbody class="divide-y divide-default">
              <tr
                v-for="r in runs"
                :key="r.id"
                data-backup-history-row
              >
                <td class="py-2 pr-3 whitespace-nowrap">
                  {{ fmt.date(r.finished_at ?? r.created_at) }}
                </td>
                <td class="py-2 pr-3">
                  {{ r.destination_name }}
                  <span
                    v-if="r.contents?.imported"
                    class="text-xs text-muted"
                  > · {{ t('backup.runs.imported') }}</span>
                  <span
                    v-if="r.contents?.same_key === false"
                    class="text-xs text-warning"
                  > · {{ t('backup.runs.otherKey') }}</span>
                </td>
                <td class="py-2 pr-3">
                  {{ t(`backup.triggers.${r.trigger}`) }}
                </td>
                <td class="py-2 pr-3">
                  <UBadge
                    :color="statusColor(r.status)"
                    variant="subtle"
                    :label="t(`backup.statuses.${r.status}`)"
                  />
                  <p
                    v-if="r.status === 'failed' && r.error"
                    class="mt-1 text-xs text-error"
                  >
                    {{ runError(r) }}
                  </p>
                  <p
                    v-if="r.request && codeText(r.request.code)"
                    class="mt-1 text-xs text-error"
                  >
                    {{ codeText(r.request.code) }}
                  </p>
                </td>
                <td class="py-2 pr-3 whitespace-nowrap">
                  {{ size(r.size_bytes) }}
                  <span
                    v-if="r.contents?.modules?.length"
                    class="text-xs text-muted"
                  > · {{ t('backup.runs.modules', { count: r.contents.modules.length }) }}</span>
                </td>
                <td class="py-2 pr-3 text-xs">
                  {{ r.restore_tested_at ? t('backup.runs.tested', { date: fmt.date(r.restore_tested_at) }) : t('backup.runs.untested') }}
                </td>
                <td class="py-2">
                  <div
                    v-if="r.status === 'succeeded'"
                    class="flex justify-end gap-2"
                  >
                    <UButton
                      size="xs"
                      color="neutral"
                      variant="outline"
                      icon="i-lucide-shield-check"
                      :loading="busy === `verify:${r.id}` || (active(r.request?.status) && r.request?.mode === 'verify')"
                      :disabled="runBusy(r)"
                      :label="t('backup.runs.verify')"
                      data-backup-verify
                      @click="act(`verify:${r.id}`, `/api/backups/runs/${encodeURIComponent(r.id)}/verify`, undefined, 'backup.runs.verifyRequested')"
                    />
                    <UButton
                      size="xs"
                      color="warning"
                      variant="outline"
                      icon="i-lucide-history"
                      :loading="active(r.request?.status) && r.request?.mode === 'restore'"
                      :disabled="runBusy(r)"
                      :label="t('backup.runs.restore')"
                      data-backup-restore
                      @click="askRestore(r)"
                    />
                  </div>
                  <RequestProgress
                    :active="runBusy(r)"
                    :label="r.request?.mode === 'restore' ? t('backup.runs.restoring') : active(r.status) ? t(`backup.statuses.${r.status}`) : t('backup.runs.verifying')"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </UCard>
    </template>

    <BackupDestinationModal
      v-model:open="destOpen"
      :destination="destEdit"
      @saved="onSaved"
    />
    <BackupKeyModal
      v-model:open="keyOpen"
      :mode="keyMode"
      :value="keyValue"
      :fingerprint="keyFingerprint"
      @done="load"
      @cleared="clearKey"
    />
    <ConfirmModal
      v-model:open="removeOpen"
      :title="t('backup.destinations.removeTitle', { name: removeTarget?.name ?? '' })"
      :body="t('backup.destinations.removeBody')"
      :confirm-label="t('backup.destinations.remove')"
      color="error"
      :loading="!!removeTarget && busy === `remove:${removeTarget.id}`"
      @confirm="confirmRemove"
    />
    <ConfirmModal
      v-model:open="restoreOpen"
      :title="t('backup.restoreModal.title', { date: fmt.date(restoreRun?.finished_at ?? restoreRun?.created_at) })"
      :body="t('backup.restoreModal.body')"
      :ack="t('backup.restoreModal.ack')"
      :confirm-label="t('backup.restoreModal.confirm')"
      color="error"
      :loading="!!restoreRun && busy === `restore:${restoreRun.id}`"
      @confirm="confirmRestore"
    >
      <div
        v-if="restoreRun"
        class="space-y-1 text-sm"
        data-backup-restore-modal
      >
        <p class="font-semibold text-error">
          {{ t('backup.restoreModal.lost') }}
        </p>
        <p
          v-if="restoreRun.contents?.appliance_version"
          class="text-xs text-muted"
        >
          {{ t('backup.restoreModal.version', { version: restoreRun.contents.appliance_version }) }}
        </p>
      </div>
    </ConfirmModal>
  </PageShell>
</template>
