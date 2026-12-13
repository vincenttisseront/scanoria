<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

1.1.40 : section DAST de la modale de lancement. Quand le profil couvre la
catégorie dast, la modale montre les modules DAST installés, ce que chacun
fera avec la cible et le mode choisis, et demande ce qui manque : cible à
déclarer (administrateur, modale habituelle avec attestation et
authentification), application LLM, mode actif (confirmé par une modale au
lancement), recette en DAST actif, connecteur IA. Rien n'est sauté en
silence ; le runner reste seul juge.
-->

<script lang="ts">
/** Choix transmis au lancement : cible (ou aucune), mode, confirmation du mode actif. */
</script>

<script setup lang="ts">
import { dastModuleStatus, type DastLaunchModule, type DastLaunchTarget, type DastMode, type DastModuleStatus, type DastTarget } from '#shared/dast'

export interface DastLaunchChoice {
  targetId: string | null
  targetName: string | null
  targetUrl: string | null
  mode: 'passive' | 'active'
  /** Mode actif pas encore confirmé sur la cible : confirmé par une modale avant le lancement. */
  needsConfirm: boolean
  /** Cible résolue par l'appliance (la confirmation du mode actif l'exige). */
  resolved: boolean
  /** Le profil couvre le DAST et au moins un module DAST est installé. */
  covers: boolean
  /** Préparation en cours : le lancement attend. */
  loading: boolean
}

interface Readiness {
  covers_dast: boolean
  ai_connector: boolean
  project_no_send: boolean
  modules: DastLaunchModule[]
  targets: DastLaunchTarget[]
  default_target_id: string | null
}

const props = defineProps<{ projectId: string, profile: string }>()
const model = defineModel<DastLaunchChoice>({ required: true })
const { t } = useI18n()
const { api } = useApi()
const session = useSession()
const isAdmin = computed(() => session.can('admin'))

const NONE = 'none'
const data = ref<Readiness | null>(null)
const loading = ref(false)
const declareOpen = ref(false)
const declareLlm = ref(false)

async function load(select?: string) {
  loading.value = true
  model.value = { ...model.value, loading: true }
  try {
    const q = props.profile ? `?profile=${encodeURIComponent(props.profile)}` : ''
    data.value = await api<Readiness>(`/api/projects/${encodeURIComponent(props.projectId)}/dast-readiness${q}`)
    const keep = select ?? (data.value.targets.some(x => x.id === model.value.targetId) ? model.value.targetId : data.value.default_target_id)
    model.value = { ...model.value, targetId: keep ?? null, covers: data.value.covers_dast && data.value.modules.length > 0, loading: false }
  }
  catch {
    data.value = null
    model.value = { ...model.value, covers: false, loading: false }
  }
  finally {
    loading.value = false
  }
}
watch(() => [props.projectId, props.profile], () => load(), { immediate: true })

const target = computed(() => data.value?.targets.find(x => x.id === model.value.targetId) ?? null)
const targetItems = computed(() => [
  { label: t('scanLaunch.dast.noTarget'), value: NONE },
  ...(data.value?.targets ?? []).map(x => ({ label: `${x.name} (${x.url})`, value: x.id })),
])
const targetValue = computed({
  get: () => model.value.targetId ?? NONE,
  set: (v: string) => {
    model.value = { ...model.value, targetId: v === NONE ? null : v }
  },
})
const modeItems = computed(() => [
  { label: t('scanLaunch.dast.passive'), value: 'passive' },
  { label: t('scanLaunch.dast.active'), value: 'active', disabled: !isAdmin.value },
])
const mode = computed({
  get: () => model.value.mode,
  set: (v: DastMode) => {
    model.value = { ...model.value, mode: v }
  },
})
/** Mode actif sur une cible pas encore confirmée : la modale le confirme avant le lancement. */
const needsActiveConfirm = computed(() => model.value.mode === 'active' && !!target.value && !target.value.active_confirmed)
watch([target, needsActiveConfirm], ([tg, need]) => {
  const next = { targetUrl: tg?.url ?? null, targetName: tg?.name ?? null, needsConfirm: need, resolved: tg?.resolved === true }
  const cur = model.value
  if (cur.targetUrl !== next.targetUrl || cur.targetName !== next.targetName || cur.needsConfirm !== next.needsConfirm || cur.resolved !== next.resolved) {
    model.value = { ...cur, ...next }
  }
}, { immediate: true })

/** Analyse active d'une cible permanente (l'agent navigateur l'accepte depuis la 1.2.4) : avertissement rouge. */
const permanentActive = computed(() => target.value?.kind === 'permanent' && mode.value === 'active')
const rows = computed(() => (data.value?.modules ?? []).map(m => ({
  module: m,
  status: dastModuleStatus(m, target.value, model.value.mode, data.value?.ai_connector === true, data.value?.project_no_send === true) as DastModuleStatus,
})))
const readyCount = computed(() => rows.value.filter(r => r.status === 'ready').length)
const statusColor = (s: DastModuleStatus) => (s === 'ready' ? 'success' : s === 'needs-ai' || s === 'needs-recette' ? 'neutral' : 'warning')

function declare(llm: boolean) {
  declareLlm.value = llm
  declareOpen.value = true
}
async function onCreated(created: DastTarget) {
  declareOpen.value = false
  await load(created.id)
}
</script>

<template>
  <div>
    <p
      v-if="loading && !data"
      class="flex items-center gap-2 text-sm text-muted"
      data-scan-dast-loading
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="animate-spin"
      />
      {{ t('scanLaunch.dast.loading') }}
    </p>
    <div
      v-else-if="data && data.covers_dast && data.modules.length"
      class="space-y-3 rounded-md border border-default p-3"
      data-scan-dast
    >
      <div class="flex items-center justify-between gap-2">
        <p class="text-sm font-medium">
          {{ t('scanLaunch.dast.title') }}
        </p>
        <UBadge
          :color="readyCount === data.modules.length ? 'success' : 'warning'"
          variant="subtle"
          :label="t('scanLaunch.dast.summary', { ready: readyCount, total: data.modules.length })"
          data-scan-dast-summary
        />
      </div>
      <UFormField :label="t('scanLaunch.dast.target')">
        <div class="flex gap-2">
          <USelect
            v-model="targetValue"
            :items="targetItems"
            class="w-full"
            data-scan-dast-target
          />
          <UButton
            v-if="isAdmin"
            size="sm"
            color="neutral"
            variant="soft"
            icon="i-lucide-plus"
            :label="t('scanLaunch.dast.declare')"
            data-scan-dast-declare
            @click="declare(false)"
          />
        </div>
      </UFormField>
      <UFormField
        v-if="target"
        :label="t('scanLaunch.dast.mode')"
        :help="isAdmin ? undefined : t('scanLaunch.dast.activeAdminOnly')"
      >
        <URadioGroup
          v-model="mode"
          orientation="horizontal"
          :items="modeItems"
          data-scan-dast-mode
        />
      </UFormField>
      <UAlert
        v-if="needsActiveConfirm"
        color="warning"
        variant="subtle"
        icon="i-lucide-triangle-alert"
        :title="t('scanLaunch.dast.activeWarning', { url: target!.url })"
        :description="t('scanLaunch.dast.activeNeedsConfirm')"
        data-scan-dast-active-warning
      />
      <UAlert
        v-if="permanentActive"
        color="error"
        variant="subtle"
        icon="i-lucide-triangle-alert"
        :title="t('scanLaunch.dast.permanentWarning')"
        data-scan-dast-permanent-warning
      />
      <ul
        class="space-y-2"
        data-scan-dast-modules
      >
        <li
          v-for="r in rows"
          :key="r.module.id"
          class="text-sm"
          :data-dast-module="r.module.id"
          :data-dast-status="r.status"
        >
          <div class="flex items-center justify-between gap-2">
            <span>{{ r.module.name }}</span>
            <UBadge
              :color="statusColor(r.status)"
              variant="subtle"
              :label="t(`scanLaunch.dast.status.${r.status}`)"
            />
          </div>
          <div
            v-if="r.status !== 'ready'"
            class="mt-1 flex flex-wrap items-center gap-2 text-muted"
          >
            <span>{{ t(`scanLaunch.dast.hint.${r.status}`) }}</span>
            <UButton
              v-if="(r.status === 'no-target' || r.status === 'needs-kind') && isAdmin"
              size="xs"
              variant="link"
              :label="t('scanLaunch.dast.declare')"
              @click="declare(false)"
            />
            <UButton
              v-else-if="r.status === 'needs-llm-app' && isAdmin"
              size="xs"
              variant="link"
              :label="t('scanLaunch.dast.declareLlm')"
              @click="declare(true)"
            />
            <UButton
              v-else-if="r.status === 'needs-active' && isAdmin"
              size="xs"
              variant="link"
              :label="t('scanLaunch.dast.useActive')"
              @click="mode = 'active'"
            />
            <UButton
              v-else-if="r.status === 'needs-passive'"
              size="xs"
              variant="link"
              :label="t('scanLaunch.dast.usePassive')"
              @click="mode = 'passive'"
            />
            <UButton
              v-else-if="r.status === 'target-unresolved'"
              size="xs"
              variant="link"
              :loading="loading"
              :label="t('scanLaunch.dast.refresh')"
              @click="load()"
            />
            <UButton
              v-else-if="r.status === 'needs-recette' && isAdmin && target?.kind === 'ephemeral'"
              size="xs"
              variant="link"
              to="/system/dast"
              :label="t('scanLaunch.dast.useAsRecette')"
            />
            <UButton
              v-else-if="r.status === 'needs-recette'"
              size="xs"
              variant="link"
              :to="`/projects/${projectId}#project-deploy`"
              :label="t('scanLaunch.dast.openRecette')"
            />
            <UButton
              v-else-if="r.status === 'needs-ai' && isAdmin"
              size="xs"
              variant="link"
              to="/system/ai"
              :label="t('scanLaunch.dast.openAi')"
            />
          </div>
        </li>
      </ul>
      <DastTargetModal
        v-model:open="declareOpen"
        :prefill="{ projectId, llmApp: declareLlm }"
        @created="onCreated"
      />
    </div>
  </div>
</template>
