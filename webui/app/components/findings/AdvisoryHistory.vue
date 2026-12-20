<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Historique de l'avis d'un résultat de dépendance (1.3.0, W15), dans la fiche :
publication, modification et retrait par la source, lus dans les changements
de la base OSV (GET /api/findings/:id/advisories). Un avis retiré ne compte
plus dans le gate : la fiche le dit. Rien ne s'affiche sans historique connu.
Lecture seule.
-->

<script setup lang="ts">
const props = defineProps<{ findingId: string }>()

const { t } = useI18n()
const { api } = useApi()
const fmt = useFormat()

interface AdvisoryEvent {
  advisory_id: string
  ecosystem: string
  change: 'new' | 'modified' | 'withdrawn' | 'removed'
  modified_at: string | null
  withdrawn_at: string | null
  seen_at: string
}
interface AdvisoriesOut {
  ids: string[]
  withdrawn: { advisory_id: string, ecosystem: string, withdrawn_at: string | null } | null
  events: AdvisoryEvent[]
  truncated: boolean
}

const data = ref<AdvisoriesOut | null>(null)
const loading = ref(false)
const failed = ref(false)

let seq = 0
watch(() => props.findingId, async (id) => {
  const mine = ++seq
  data.value = null
  failed.value = false
  loading.value = true
  try {
    const out = await api<AdvisoriesOut>(`/api/findings/${encodeURIComponent(id)}/advisories`)
    if (mine === seq) data.value = out
  }
  catch {
    if (mine === seq) failed.value = true
  }
  finally {
    if (mine === seq) loading.value = false
  }
}, { immediate: true })

const visible = computed(() => loading.value || failed.value || !!data.value?.withdrawn || !!data.value?.events.length)
const ICONS: Record<AdvisoryEvent['change'], string> = {
  new: 'i-lucide-circle-plus',
  modified: 'i-lucide-pencil',
  withdrawn: 'i-lucide-circle-slash',
  removed: 'i-lucide-circle-minus',
}
/** Date amont de l'événement si elle est connue, sinon la date où l'appliance l'a vu. */
const when = (e: AdvisoryEvent) => fmt.date(e.change === 'withdrawn' ? (e.withdrawn_at ?? e.seen_at) : (e.modified_at ?? e.seen_at))
</script>

<template>
  <section
    v-if="visible"
    id="finding-advisories"
    data-slot="advisory-history"
    class="space-y-2"
    :aria-busy="loading ? 'true' : undefined"
  >
    <div class="flex items-center gap-2">
      <UIcon
        name="i-lucide-history"
        class="size-4 text-muted"
      />
      <h3 class="text-sm font-medium">
        {{ t('findings.advisories.title') }}
      </h3>
    </div>

    <UProgress
      v-if="loading"
      size="xs"
      animation="carousel"
      :aria-label="t('findings.advisories.loading')"
    />

    <UAlert
      v-else-if="failed"
      color="warning"
      variant="subtle"
      icon="i-lucide-triangle-alert"
      :title="t('findings.advisories.failed')"
    />

    <template v-else-if="data">
      <UAlert
        v-if="data.withdrawn"
        data-slot="advisory-withdrawn"
        color="info"
        variant="subtle"
        icon="i-lucide-circle-slash"
        :title="t('findings.advisories.withdrawnTitle', { id: data.withdrawn.advisory_id })"
        :description="data.withdrawn.withdrawn_at
          ? t('findings.advisories.withdrawnOn', { date: fmt.date(data.withdrawn.withdrawn_at) })
          : t('findings.advisories.withdrawnUndated')"
      />
      <ol
        v-if="data.events.length"
        class="space-y-1"
        :aria-label="t('findings.advisories.list')"
      >
        <li
          v-for="(e, i) in data.events"
          :key="i"
          data-slot="advisory-event"
          :data-change="e.change"
          class="flex items-start gap-2 text-xs"
        >
          <UIcon
            :name="ICONS[e.change]"
            class="mt-0.5 size-3.5 shrink-0 text-muted"
          />
          <span>
            <span class="font-medium">{{ t(`findings.advisories.change.${e.change}`) }}</span>
            {{ ' ' }}<span class="font-mono">{{ e.advisory_id }}</span>
            <span class="text-muted"> · {{ e.ecosystem }} · {{ when(e) }}</span>
          </span>
        </li>
      </ol>
      <p
        v-if="data.truncated"
        class="text-xs text-muted"
      >
        {{ t('findings.advisories.truncated') }}
      </p>
    </template>
  </section>
</template>
