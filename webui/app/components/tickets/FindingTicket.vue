<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

H9 : ticket d'un résultat, dans le panneau de détail. État (ouvert, fermé),
dernière synchronisation, analyse de vérification lancée à la fermeture,
mention « proposé par IA » (I26) ; sinon pourquoi aucun ticket n'existe, et
pour un opérateur le bouton de création immédiate d'un résultat confirmé.
L'appliance ne ferme jamais un ticket.
-->

<script setup lang="ts">
const props = defineProps<{ findingId: string, status: string }>()
const { t, te } = useI18n()
const { api, errorMessage } = useApi()
const toast = useToast()
const fmt = useFormat()
const session = useSession()

interface Ticket {
  id: string
  external_id: string
  external_url: string
  state: 'open' | 'closed'
  title: string
  ai_drafted: boolean
  linked_by: string
  last_synced_at: string | null
  closed_at: string | null
  verify_scan: { id: string, number: number, status: string } | null
  tracker: { id: string, kind: string, name: string }
}
interface View { ticket: Ticket | null, can_create: boolean, reason: string | null, automatic: boolean, project: { tracker: { name: string } | null, target: string | null } }

const view = ref<View | null>(null)
const loading = ref(false)
const creating = ref(false)

async function load() {
  loading.value = true
  try {
    view.value = await api<View>(`/api/tickets/findings/${props.findingId}`)
  }
  catch {
    view.value = null
  }
  finally {
    loading.value = false
  }
}
watch(() => [props.findingId, props.status], load, { immediate: true })

const reasonLabel = (r: string) => (te(`tickets.reasons.${r}`) ? t(`tickets.reasons.${r}`) : r)

async function create() {
  creating.value = true
  try {
    const r = await api<View & { outcome: string }>(`/api/tickets/findings/${props.findingId}`, { method: 'POST', body: {} })
    view.value = r
    toast.add({ title: t(`tickets.outcome.${r.outcome}`), color: 'success' })
  }
  catch (err) {
    const data = (err as { data?: { data?: { reason?: string } } }).data?.data
    toast.add({ title: data?.reason ? reasonLabel(data.reason) : errorMessage(err), color: 'error' })
  }
  finally {
    creating.value = false
  }
}
</script>

<template>
  <UCard data-testid="finding-ticket">
    <template #header>
      <h4 class="font-semibold">
        {{ t('tickets.finding.title') }}
      </h4>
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
      v-else-if="view?.ticket"
      class="space-y-2 text-sm"
    >
      <div class="flex flex-wrap items-center gap-2">
        <ULink
          :to="view.ticket.external_url"
          target="_blank"
          rel="noopener noreferrer"
          class="font-medium text-primary"
          data-testid="finding-ticket-link"
        >
          {{ view.ticket.tracker.name }} {{ view.ticket.external_id }}
        </ULink>
        <UBadge
          variant="subtle"
          :color="view.ticket.state === 'open' ? 'warning' : 'success'"
          :label="t(`tickets.finding.state.${view.ticket.state}`)"
        />
        <UBadge
          v-if="view.ticket.ai_drafted"
          variant="subtle"
          color="primary"
          icon="i-lucide-sparkles"
          :label="t('tickets.finding.aiDrafted')"
        />
        <UBadge
          v-if="view.ticket.linked_by !== 'created'"
          variant="subtle"
          color="neutral"
          :label="t(`tickets.finding.linked.${view.ticket.linked_by}`)"
        />
      </div>
      <p class="break-words">
        {{ view.ticket.title }}
      </p>
      <p class="text-xs text-muted">
        {{ view.ticket.last_synced_at ? t('tickets.finding.synced', { date: fmt.date(view.ticket.last_synced_at) }) : t('tickets.finding.neverSynced') }}
        <template v-if="view.ticket.closed_at">
          · {{ t('tickets.finding.closed', { date: fmt.date(view.ticket.closed_at) }) }}
        </template>
      </p>
      <p
        v-if="view.ticket.verify_scan"
        class="text-xs"
      >
        <ULink
          :to="`/scans/${view.ticket.verify_scan.id}`"
          class="text-primary"
        >
          {{ t('tickets.finding.verifyScan', { n: view.ticket.verify_scan.number }) }}
        </ULink>
        · {{ view.ticket.verify_scan.status }}
      </p>
    </div>
    <div
      v-else-if="view"
      class="space-y-2 text-sm"
    >
      <p class="text-muted">
        {{ view.automatic ? t('tickets.finding.willCreate', { tracker: view.project.tracker?.name ?? '' }) : reasonLabel(view.reason ?? 'not-confirmed') }}
      </p>
      <UButton
        v-if="view.can_create && session.can('operator')"
        size="xs"
        icon="i-lucide-ticket-plus"
        :loading="creating"
        :label="t('tickets.finding.create')"
        data-testid="finding-ticket-create"
        @click="create"
      />
    </div>
  </UCard>
</template>
