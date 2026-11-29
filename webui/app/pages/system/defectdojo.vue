<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Export vers DefectDojo (0.10 chantier B) : automatique dès que le module est
installé et actif (principe 8). La page montre ce qui a été décidé (module,
jeton rangé par la mise en service, jamais sa valeur), les derniers exports et
permet de relancer un export abandonné après 20 essais.
-->

<script setup lang="ts">
const { t, te } = useI18n()
const fmt = useFormat()
useHead({ title: computed(() => t('dojo.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const session = useSession()

interface ExportRow {
  scan_id: string
  scan_number: number
  project_id: string
  project_slug: string
  project_name: string
  status: 'pending' | 'sent' | 'failed'
  attempts: number
  last_error: string | null
  product_id: number | null
  engagement_id: number | null
  sent_at: string | null
  finished_at: string | null
}
interface Status {
  installed: boolean
  active: boolean
  export_enabled: boolean
  url: string | null
  token: boolean
  counts: { pending: number, sent: number, failed: number }
  exports: ExportRow[]
}

const status = ref<Status | null>(null)
const loading = ref(false)
const retrying = ref<string | null>(null)

const state = computed(() => {
  const s = status.value
  if (!s) return null
  if (!s.installed) return 'notInstalled'
  if (!s.active) return 'inactive'
  if (!s.export_enabled) return 'exportOff'
  if (!s.token) return 'noToken'
  return 'ready'
})

function errorLabel(code: string | null): string {
  return code && te(`dojo.errors.${code}`) ? t(`dojo.errors.${code}`) : t('dojo.errors.E_DOJO_UNREACHABLE')
}

async function load() {
  loading.value = true
  try {
    status.value = await api<Status>('/api/system/defectdojo')
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}

async function retry(row: ExportRow) {
  retrying.value = row.scan_id
  try {
    await api(`/api/system/defectdojo/exports/${row.scan_id}/retry`, { method: 'POST' })
    toast.add({ title: t('dojo.retried'), color: 'success' })
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    retrying.value = null
  }
}

onMounted(() => {
  if (session.can('admin')) void load()
})
</script>

<template>
  <PageShell :title="t('dojo.title')">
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
              {{ t('dojo.help') }}
            </p>
            <UButton
              variant="soft"
              color="neutral"
              icon="i-lucide-refresh-cw"
              :loading="loading"
              :label="t('dojo.refresh')"
              data-testid="dojo-refresh"
              @click="load"
            />
          </div>
        </template>
        <div
          v-if="loading && !status"
          class="flex items-center gap-2 text-sm text-muted"
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="animate-spin"
          />
          {{ t('app.loading') }}
        </div>
        <template v-else-if="status">
          <UAlert
            :color="state === 'ready' ? 'success' : 'neutral'"
            variant="subtle"
            :icon="state === 'ready' ? 'i-lucide-circle-check' : 'i-lucide-info'"
            :title="t(`dojo.state.${state}`)"
            data-testid="dojo-state"
          />
          <p
            v-if="status.url"
            class="mt-2 text-sm"
          >
            <a
              :href="status.url"
              target="_blank"
              rel="noopener noreferrer"
              class="text-primary underline"
            >{{ status.url }}</a>
          </p>
          <p class="mt-2 text-sm text-muted">
            {{ t('dojo.counts', status.counts) }}
          </p>
        </template>
      </UCard>

      <UCard
        v-if="status?.exports.length"
        class="mt-4"
      >
        <template #header>
          <h2 class="font-medium">
            {{ t('dojo.latest') }}
          </h2>
        </template>
        <ul class="divide-y divide-default text-sm">
          <li
            v-for="e in status.exports"
            :key="e.scan_id"
            class="flex flex-wrap items-center justify-between gap-2 py-2"
            data-testid="dojo-export"
          >
            <div class="min-w-0">
              <NuxtLink
                :to="`/scans/${e.scan_id}`"
                class="font-medium hover:underline"
              >
                {{ e.project_name }} #{{ e.scan_number }}
              </NuxtLink>
              <UBadge
                class="ms-2"
                variant="subtle"
                :color="e.status === 'sent' ? 'success' : e.status === 'failed' ? 'error' : 'neutral'"
                :label="t(`dojo.status.${e.status}`)"
              />
              <div class="text-xs text-muted">
                <template v-if="e.sent_at">
                  {{ t('dojo.sentAt', { date: fmt.date(e.sent_at) }) }}
                </template>
                <template v-else>
                  {{ t('dojo.attempts', { n: e.attempts }) }}
                </template>
                <template v-if="e.last_error">
                  · {{ errorLabel(e.last_error) }}
                </template>
              </div>
            </div>
            <UButton
              v-if="e.status === 'failed'"
              size="xs"
              variant="soft"
              icon="i-lucide-rotate-ccw"
              :loading="retrying === e.scan_id"
              :label="t('dojo.retry')"
              data-testid="dojo-retry"
              @click="retry(e)"
            />
          </li>
        </ul>
      </UCard>
    </template>
  </PageShell>
</template>
