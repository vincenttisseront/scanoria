<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

H9 : tickets d'un projet. Gestionnaire effectif (la forge du projet par
défaut), cible et état (droit manquant, clé absente…). Un administrateur
choisit un autre gestionnaire (Jira déclaré dans Système > Tickets), la clé
de projet Jira ou un autre dépôt de la forge, et la gravité minimale.
-->

<script setup lang="ts">
const props = defineProps<{ projectId: string }>()
const { t, te } = useI18n()
const { api, errorMessage } = useApi()
const toast = useToast()
const session = useSession()

interface View {
  tracker: { id: string, kind: string, name: string } | null
  automatic: boolean
  target: string | null
  status: string
  min_severity: (typeof SEVERITIES)[number]
  ai_opt_out: boolean
}
interface Tracker { id: string, kind: string, name: string, enabled: boolean }

const view = ref<View | null>(null)
const trackers = ref<Tracker[]>([])
const loading = ref(false)

async function load() {
  loading.value = true
  try {
    view.value = await api<View>(`/api/tickets/projects/${props.projectId}`)
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}
onMounted(load)

const statusLabel = (s: string) => (te(`tickets.status.${s}`) ? t(`tickets.status.${s}`) : s)
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'off'] as const
const severityItems = computed(() => SEVERITIES.map(s => ({ label: t(`tickets.minSeverity.${s}`), value: s })))

const editOpen = ref(false)
const saving = ref(false)
const form = reactive<{ tracker: string, project_key: string, min_severity: (typeof SEVERITIES)[number] }>({ tracker: 'auto', project_key: '', min_severity: 'high' })
const trackerItems = computed(() => [
  { label: t('tickets.project.forgeDefault'), value: 'auto' },
  ...trackers.value.filter(tr => tr.enabled).map(tr => ({ label: `${tr.name} (${t(`tickets.kinds.${tr.kind}`)})`, value: tr.id })),
])
const chosenJira = computed(() => trackers.value.find(tr => tr.id === form.tracker)?.kind === 'jira')
const canSave = computed(() => !chosenJira.value || /^[A-Z][A-Z0-9_]{0,29}$/.test(form.project_key.trim()))

async function openEdit() {
  if (!view.value) return
  form.tracker = view.value.automatic || !view.value.tracker ? 'auto' : view.value.tracker.id
  form.project_key = view.value.automatic ? '' : (view.value.target ?? '')
  form.min_severity = view.value.min_severity
  editOpen.value = true
  try {
    trackers.value = (await api<{ items: Tracker[] }>('/api/tickets/trackers')).items
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
}

async function save() {
  saving.value = true
  try {
    view.value = await api<View>(`/api/tickets/projects/${props.projectId}`, {
      method: 'PUT',
      body: { tracker_id: form.tracker === 'auto' ? null : form.tracker, project_key: form.project_key.trim() || null, min_severity: form.min_severity },
    })
    editOpen.value = false
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    saving.value = false
  }
}
</script>

<template>
  <UCard data-testid="project-tickets">
    <template #header>
      <div class="flex items-center justify-between gap-2">
        <h3 class="font-semibold">
          {{ t('tickets.project.title') }}
        </h3>
        <UButton
          v-if="session.can('admin') && view"
          size="xs"
          variant="soft"
          icon="i-lucide-settings-2"
          :label="t('common.edit')"
          data-testid="project-tickets-edit"
          @click="openEdit"
        />
      </div>
    </template>
    <div
      v-if="loading && !view"
      class="flex items-center gap-2 text-sm text-muted"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="animate-spin"
      />
      {{ t('app.loading') }}
    </div>
    <div
      v-else-if="view"
      class="space-y-2 text-sm"
    >
      <p>
        <span v-if="view.tracker">{{ view.tracker.name }}</span>
        <span
          v-if="view.target"
          class="font-mono text-xs"
        > · {{ view.target }}</span>
        <UBadge
          v-if="view.automatic"
          class="ms-2"
          variant="subtle"
          color="neutral"
          :label="t('tickets.project.auto')"
        />
      </p>
      <p class="text-xs text-muted">
        {{ t('tickets.project.minSeverity', { level: t(`tickets.minSeverity.${view.min_severity}`) }) }}
        <template v-if="view.ai_opt_out">
          · {{ t('tickets.project.aiOptOut') }}
        </template>
      </p>
      <UAlert
        v-if="view.status !== 'ok'"
        :color="view.status === 'missing-permission' ? 'warning' : 'neutral'"
        variant="subtle"
        icon="i-lucide-info"
        :title="statusLabel(view.status)"
        data-testid="project-tickets-status"
      />
    </div>

    <UModal
      v-model:open="editOpen"
      :title="t('tickets.project.title')"
      :dismissible="!saving"
    >
      <template #body>
        <div class="space-y-4">
          <UFormField :label="t('tickets.project.tracker')">
            <USelect
              v-model="form.tracker"
              :items="trackerItems"
              class="w-full"
            />
          </UFormField>
          <UFormField
            :label="chosenJira ? t('tickets.project.jiraKey') : t('tickets.project.repo')"
            :help="chosenJira ? t('tickets.project.jiraKeyHelp') : t('tickets.project.repoHelp')"
          >
            <UInput
              v-model="form.project_key"
              :placeholder="chosenJira ? 'SEC' : 'equipe/tickets'"
              class="w-full"
              data-testid="project-tickets-key"
            />
          </UFormField>
          <UFormField :label="t('tickets.project.severity')">
            <USelect
              v-model="form.min_severity"
              :items="severityItems"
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
            @click="editOpen = false"
          />
          <UButton
            :loading="saving"
            :disabled="!canSave"
            :label="t('common.save')"
            data-testid="project-tickets-save"
            @click="save"
          />
        </div>
      </template>
    </UModal>
  </UCard>
</template>
