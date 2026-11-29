<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Rapports mensuels (F10, I20, 0.9 chantier A) : rapport global et rapports
des projets abonnés, produits le 1er de chaque mois, PDF téléchargeable.
Un rapport commenté par l'IA porte le badge « IA ». Un administrateur peut
produire à nouveau le rapport d'un mois écoulé.
-->

<script setup lang="ts">
const { t } = useI18n()
useHead({ title: computed(() => t('reports.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const session = useSession()
const route = useRoute()

interface Report {
  id: string
  period: string
  project_id: string | null
  project_name: string | null
  status: string
  pdf_size: number | null
  error: string | null
  ai_commented: boolean
  summary: { new: number, fixed: number, open: number, open_critical: number } | null
}
const reports = ref<Report[]>([])
const projects = ref<{ id: string, name: string }[]>([])
const loading = ref(false)
const highlighted = computed(() => (typeof route.query.id === 'string' ? route.query.id : null))

async function load() {
  loading.value = true
  try {
    reports.value = (await api<{ reports: Report[] }>('/api/reports/monthly')).reports
    if (session.can('admin') && !projects.value.length) projects.value = (await api<{ items: { id: string, name: string }[] }>('/api/projects')).items
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  void load()
  // Rapport en cours de production : la liste se met à jour seule.
  timer = setInterval(() => {
    if (reports.value.some(r => r.status === 'pending')) void load()
  }, 10_000)
})
onBeforeUnmount(() => clearInterval(timer))

const periods = computed(() => {
  const now = new Date()
  return Array.from({ length: 12 }, (_, i) => {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1 - i, 1))
    const v = d.toISOString().slice(0, 10)
    return { label: v.slice(0, 7), value: v }
  })
})
const projectItems = computed(() => [{ label: t('reports.global'), value: 'all' }, ...projects.value.map(p => ({ label: p.name, value: p.id }))])
const genOpen = ref(false)
const gen = reactive({ period: '', project_id: 'all' })
const generating = ref(false)
function openGen() {
  gen.period = periods.value[0]!.value
  genOpen.value = true
}
async function generate() {
  generating.value = true
  try {
    await api('/api/reports/monthly', { method: 'POST', body: { period: gen.period, project_id: gen.project_id === 'all' ? null : gen.project_id } })
    genOpen.value = false
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    generating.value = false
  }
}
const statusColor = (s: string) => (s === 'done' ? 'success' : s === 'error' ? 'error' : 'neutral')
</script>

<template>
  <PageShell :title="t('reports.title')">
    <UCard>
      <template #header>
        <div class="flex items-center justify-between gap-2">
          <p class="text-sm text-muted">
            {{ t('reports.help') }}
          </p>
          <UButton
            v-if="session.can('admin')"
            icon="i-lucide-refresh-cw"
            variant="soft"
            :label="t('reports.generate')"
            @click="openGen"
          />
        </div>
      </template>
      <div
        v-if="loading && !reports.length"
        class="flex items-center gap-2 text-sm text-muted"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="animate-spin"
        />
        {{ t('app.loading') }}
      </div>
      <p
        v-else-if="!reports.length"
        class="text-sm text-muted"
      >
        {{ t('reports.none') }}
      </p>
      <ul
        v-else
        class="divide-y divide-default text-sm"
      >
        <li
          v-for="r in reports"
          :key="r.id"
          class="flex flex-wrap items-center justify-between gap-2 py-2"
          :class="{ 'bg-elevated': highlighted === r.id }"
          data-testid="report-row"
        >
          <div>
            <span class="font-medium">{{ r.period.slice(0, 7) }}</span>
            · {{ r.project_name ?? t('reports.global') }}
            <UBadge
              class="ms-2"
              variant="subtle"
              :color="statusColor(r.status)"
              :label="t(`reports.status.${r.status}`)"
            />
            <UBadge
              v-if="r.ai_commented"
              class="ms-1"
              variant="subtle"
              color="secondary"
              icon="i-lucide-sparkles"
              :label="t('reports.ai')"
            />
            <div
              v-if="r.summary"
              class="text-xs text-muted"
            >
              {{ t('reports.summary', r.summary) }}
            </div>
            <div
              v-if="r.error"
              class="text-xs text-error"
            >
              {{ r.error }}
            </div>
          </div>
          <UIcon
            v-if="r.status === 'pending'"
            name="i-lucide-loader-circle"
            class="animate-spin text-muted"
          />
          <UButton
            v-else-if="r.status === 'done'"
            size="xs"
            variant="soft"
            icon="i-lucide-download"
            :label="t('reports.download')"
            :href="`/api/reports/monthly/${r.id}/pdf`"
            external
            data-testid="report-download"
          />
        </li>
      </ul>
    </UCard>

    <UModal
      v-model:open="genOpen"
      :title="t('reports.generate')"
      :dismissible="!generating"
    >
      <template #body>
        <div class="space-y-3">
          <p class="text-sm text-muted">
            {{ t('reports.generateHelp') }}
          </p>
          <UFormField :label="t('reports.period')">
            <USelect
              v-model="gen.period"
              :items="periods"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('reports.scope')">
            <USelect
              v-model="gen.project_id"
              :items="projectItems"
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
            :disabled="generating"
            @click="genOpen = false"
          />
          <UButton
            :loading="generating"
            :label="t('reports.generate')"
            @click="generate"
          />
        </div>
      </template>
    </UModal>
  </PageShell>
</template>
