<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Alertes de sécurité de la forge d'un projet (1.3.5, W11) : alertes
Dependabot (GitHub) ou vulnérabilités d'analyse des dépendances (GitLab)
ouvertes, lues en lecture seule, et pour chacune si Scanoria a un résultat
non corrigé pour le même avis. Une alerte vue par la forge seule est un trou
de couverture, jamais un résultat du verdict. Rien n'est affiché pour un
projet sans forge. Textes de la forge jamais affichés comme HTML.
-->

<script setup lang="ts">
const props = defineProps<{ projectId: string }>()

interface Alert {
  source: 'dependabot' | 'gitlab'
  key: string
  ids: string[]
  ecosystem: string | null
  package: string
  manifest: string | null
  severity: string
  summary: string | null
  url: string | null
  created_on: string | null
  seen: boolean
}
interface View {
  state: 'ok' | 'permission-missing' | 'unavailable' | 'unsupported' | 'error' | null
  detail: string | null
  checked_at: string | null
  truncated: boolean
  forge: 'forgejo' | 'github' | 'gitlab' | null
  alerts: Alert[]
}

const { t } = useI18n()
const { api } = useApi()
const fmt = useFormat()
const view = ref<View | null>(null)
const loading = ref(false)

async function load() {
  loading.value = true
  try {
    view.value = await api<View>(`/api/projects/${props.projectId}/forge-alerts`)
  }
  catch {
    view.value = null
  }
  finally {
    loading.value = false
  }
}
watch(() => props.projectId, load)
onMounted(load)

const forgeOnly = computed(() => (view.value?.alerts ?? []).filter(a => !a.seen))
const httpsUrl = (u: string | null) => (u && /^https:\/\/\S+$/.test(u) ? u : null)
const SEV_COLOR: Record<string, 'error' | 'warning' | 'neutral'> = { critical: 'error', high: 'error', medium: 'warning', low: 'neutral', info: 'neutral' }
</script>

<template>
  <UCard
    v-if="view && view.forge"
    data-testid="forge-alerts"
    :aria-busy="loading ? 'true' : undefined"
  >
    <template #header>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2 class="font-semibold">
          {{ t('veille.forgeAlerts.title') }}
        </h2>
        <span class="flex items-center gap-2 text-xs text-muted">
          <UIcon
            v-if="loading"
            name="i-lucide-loader-circle"
            class="size-4 animate-spin"
            :aria-label="t('app.loading')"
          />
          <span v-if="view.checked_at">{{ t('veille.forgeAlerts.checked', { date: fmt.date(view.checked_at) }) }}</span>
        </span>
      </div>
    </template>
    <p
      v-if="!view.state"
      class="text-sm text-muted"
    >
      {{ t('veille.forgeAlerts.pending') }}
    </p>
    <UAlert
      v-else-if="view.state !== 'ok'"
      :color="view.state === 'error' ? 'error' : 'neutral'"
      variant="subtle"
      icon="i-lucide-info"
      :title="t(`veille.forgeAlerts.state.${view.state}`)"
      :description="view.state === 'permission-missing' && view.forge === 'github' ? t('veille.forgeAlerts.githubPermission') : (view.detail ?? undefined)"
      :data-testid="`forge-alerts-state-${view.state}`"
    />
    <template v-else>
      <p class="mb-2 text-sm">
        {{ t('veille.forgeAlerts.summary', { n: view.alerts.length, only: forgeOnly.length }) }}
      </p>
      <ul
        v-if="view.alerts.length"
        class="space-y-2"
      >
        <li
          v-for="a in view.alerts"
          :key="`${a.source}:${a.key}`"
          class="flex flex-wrap items-center gap-2 text-sm"
          :data-testid="`forge-alert-${a.key}`"
        >
          <UBadge
            :color="SEV_COLOR[a.severity] ?? 'neutral'"
            variant="subtle"
            size="sm"
          >
            {{ a.severity }}
          </UBadge>
          <span class="font-mono text-xs">{{ a.ids[0] }}</span>
          <span class="font-medium">{{ a.package }}</span>
          <span
            v-if="a.manifest"
            class="font-mono text-xs text-muted break-all"
          >{{ a.manifest }}</span>
          <UBadge
            v-if="!a.seen"
            color="warning"
            variant="outline"
            size="sm"
            data-slot="forge-only"
          >
            {{ t('veille.forgeAlerts.forgeOnly') }}
          </UBadge>
          <span
            v-else
            class="text-xs text-muted"
          >{{ t('veille.forgeAlerts.seen') }}</span>
          <a
            v-if="httpsUrl(a.url)"
            :href="httpsUrl(a.url)!"
            target="_blank"
            rel="noopener noreferrer"
            class="text-xs text-primary hover:underline"
          >{{ t('veille.forgeAlerts.open') }}</a>
        </li>
      </ul>
      <p
        v-if="view.truncated"
        class="mt-2 text-xs text-muted"
      >
        {{ t('veille.forgeAlerts.truncated') }}
      </p>
    </template>
  </UCard>
</template>
