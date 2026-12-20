<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Sources de la veille (1.3.6, W19), dans la page Veille : pour chaque base de
veille et chaque base de scanner lue par la couverture (W20), état, date
d'origine, âge, seuil (âge maximal du manifeste, sinon 7 jours, comme G16) et
origine (téléchargée, ou reçue par un lot hors ligne ou un miroir). Une base
trop ancienne est signalée : elle ne couvre plus rien. Indicateur d'attente
pendant le chargement.
-->

<script setup lang="ts">
interface Source {
  id: string
  name: string
  watch: boolean
  installed: boolean
  status: 'ok' | 'stale' | 'failed' | 'missing' | null
  updated_at: string | null
  age_days: number | null
  max_age_days: number
  fresh: boolean
  origin: 'bundle' | 'download' | null
  license: string | null
}
interface View { generated_at: string, sources: Source[], stale: string[], offline: boolean }

const { t } = useI18n()
const { api, errorMessage } = useApi()
const fmt = useFormat()

const data = ref<View | null>(null)
const loading = ref(false)
const error = ref<string | null>(null)

async function load() {
  loading.value = true
  error.value = null
  try {
    data.value = await api<View>('/api/veille/sources')
  }
  catch (err) {
    error.value = errorMessage(err)
  }
  finally {
    loading.value = false
  }
}
onMounted(load)

function state(s: Source): { label: string, color: 'success' | 'warning' | 'error' | 'neutral' } {
  if (!s.installed) return { label: t('veille.sources.state.notInstalled'), color: 'neutral' }
  if (s.status === 'missing' || s.status === 'failed' || s.updated_at === null) return { label: t('veille.sources.state.missing'), color: 'error' }
  if (!s.fresh) return { label: t('veille.sources.state.old'), color: 'warning' }
  return { label: t('veille.sources.state.fresh'), color: 'success' }
}
const installed = computed(() => (data.value?.sources ?? []).filter(s => s.installed))
const others = computed(() => (data.value?.sources ?? []).filter(s => !s.installed))
</script>

<template>
  <div
    class="space-y-3"
    data-testid="veille-sources"
    :aria-busy="loading ? 'true' : undefined"
  >
    <p class="text-sm text-muted">
      {{ t('veille.sources.help') }}
    </p>
    <UAlert
      v-if="error"
      color="error"
      variant="subtle"
      icon="i-lucide-circle-alert"
      :title="error"
    />
    <div
      v-if="loading"
      class="flex items-center gap-2 text-muted"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="size-4 animate-spin"
      />
      {{ t('app.loading') }}
    </div>
    <UCard v-if="data">
      <p
        v-if="!installed.length"
        class="text-sm text-muted"
        data-testid="veille-sources-empty"
      >
        {{ t('veille.sources.empty') }}
      </p>
      <table
        v-else
        class="w-full text-sm"
      >
        <thead>
          <tr class="text-left text-xs text-muted">
            <th class="py-1 pr-2 font-medium">
              {{ t('veille.sources.columns.source') }}
            </th>
            <th class="py-1 pr-2 font-medium">
              {{ t('veille.sources.columns.state') }}
            </th>
            <th class="py-1 pr-2 font-medium">
              {{ t('veille.sources.columns.updated') }}
            </th>
            <th class="py-1 pr-2 font-medium">
              {{ t('veille.sources.columns.age') }}
            </th>
            <th class="py-1 pr-2 font-medium">
              {{ t('veille.sources.columns.origin') }}
            </th>
          </tr>
        </thead>
        <tbody class="divide-y divide-default">
          <tr
            v-for="s in installed"
            :key="s.id"
            :data-testid="`veille-db-${s.id}`"
          >
            <td class="py-1.5 pr-2">
              <span class="font-medium">{{ s.name }}</span>
              <span class="ml-1 font-mono text-xs text-muted">{{ s.id }}</span>
              <span
                v-if="s.license"
                class="ml-1 text-xs text-muted"
              >· {{ s.license }}</span>
            </td>
            <td class="py-1.5 pr-2">
              <UBadge
                :color="state(s).color"
                variant="subtle"
                size="sm"
                :label="state(s).label"
              />
            </td>
            <td class="py-1.5 pr-2">
              {{ s.updated_at ? fmt.date(s.updated_at) : '—' }}
            </td>
            <td class="py-1.5 pr-2">
              {{ s.age_days === null ? '—' : t('veille.sources.age', { days: s.age_days, max: s.max_age_days }) }}
            </td>
            <td class="py-1.5 pr-2">
              {{ s.origin ? t(`veille.sources.origin.${s.origin}`) : '—' }}
            </td>
          </tr>
        </tbody>
      </table>
      <p
        v-if="others.length"
        class="mt-3 text-xs text-muted"
        data-testid="veille-sources-others"
      >
        {{ t('veille.sources.others', { list: others.map(s => s.name).join(', ') }) }}
      </p>
    </UCard>
  </div>
</template>
