<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Correctif proposé par IA (0.9, I4) dans le détail d'un résultat SAST, IaC,
Dockerfile ou workflow : proposition, vérification par le scanner rejoué sur
le code corrigé, puis PR brouillon. Rien ne s'affiche sans connecteur IA ni
pour un projet « aucun envoi à l'IA ». L'IA ne décide rien : ni statut de
tri, ni fusion.
-->

<script setup lang="ts">
const props = defineProps<{ findingId: string }>()

interface Remediation {
  id: string
  state: 'proposed' | 'verifying' | 'verified' | 'rejected' | 'open' | 'merged' | 'closed' | 'error'
  diff: string | null
  verification: { reason?: string, new_in_changed_files?: { rule: string, path: string | null, line: number | null }[] } | null
  pr_number: number | null
  pr_url: string | null
  error: string | null
  model: string | null
  model_digest: string | null
  summary: string | null
}
interface FixView { remediation: Remediation | null, task: { id: string, status: string, error: string | null } | null }
interface AiStatus { enabled: boolean, opt_out: boolean }

const { t } = useI18n()
const { api, errorMessage } = useApi()
const session = useSession()
const toast = useToast()
const { locale } = useI18n()

const view = ref<FixView | null>(null)
const ai = ref<AiStatus | null>(null)
const asking = ref(false)
let timer: ReturnType<typeof setTimeout> | null = null
let disposed = false

const rem = computed(() => view.value?.remediation ?? null)
const taskPending = computed(() => ['queued', 'running'].includes(view.value?.task?.status ?? ''))
const busy = computed(() => asking.value || taskPending.value || rem.value?.state === 'proposed' || rem.value?.state === 'verifying')
const visible = computed(() => !!rem.value || (ai.value?.enabled === true && !ai.value.opt_out))
const canRetry = computed(() => !busy.value && (!rem.value || ['rejected', 'error', 'closed'].includes(rem.value.state))
  && view.value?.task?.status !== 'skipped')
const reason = computed(() => {
  const r = rem.value?.verification?.reason
  return r ? t(`remediation.fix.reasons.${r}`) : null
})
const STATE_COLOR: Record<Remediation['state'], 'neutral' | 'info' | 'success' | 'warning' | 'error'> = {
  proposed: 'info', verifying: 'info', verified: 'success', open: 'success', merged: 'success', rejected: 'warning', closed: 'neutral', error: 'error',
}

async function load() {
  try {
    const [v, a] = await Promise.all([
      api<FixView>(`/api/findings/${encodeURIComponent(props.findingId)}/fix`),
      ai.value ? Promise.resolve(ai.value) : api<AiStatus>('/api/ai/output', { query: { kind: 'propose-fix', subject_id: props.findingId, locale: locale.value } }),
    ])
    view.value = v
    ai.value = { enabled: a.enabled, opt_out: a.opt_out }
  }
  catch {
    // Silencieux : le panneau est une aide, son absence ne change rien.
  }
  if (timer) clearTimeout(timer)
  if (!disposed && busy.value) timer = setTimeout(load, 4000)
}

async function ask() {
  asking.value = true
  try {
    await api(`/api/findings/${encodeURIComponent(props.findingId)}/fix`, { method: 'POST', body: { locale: locale.value } })
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    asking.value = false
  }
  await load()
}

watch(() => props.findingId, () => {
  view.value = null
  void load()
}, { immediate: true })
onBeforeUnmount(() => {
  disposed = true
  if (timer) clearTimeout(timer)
})
</script>

<template>
  <UCard
    v-if="visible"
    data-testid="finding-fix"
    :ui="{ body: 'space-y-2 text-sm' }"
  >
    <div class="flex flex-wrap items-center justify-between gap-2">
      <p class="flex items-center gap-2 font-medium">
        <UIcon name="i-lucide-wrench" />
        {{ t('remediation.fix.title') }}
        <UBadge
          v-if="rem"
          :color="STATE_COLOR[rem.state]"
          variant="subtle"
          :label="t(`remediation.fix.states.${rem.state}`)"
          data-testid="finding-fix-state"
        />
      </p>
      <UButton
        v-if="session.can('operator') && canRetry"
        size="xs"
        variant="soft"
        icon="i-lucide-sparkles"
        :loading="asking"
        :label="rem ? t('remediation.fix.retry') : t('remediation.fix.ask')"
        data-testid="finding-fix-ask"
        @click="ask"
      />
    </div>
    <p class="text-xs text-muted">
      {{ t('remediation.fix.help') }}
    </p>
    <p
      v-if="busy"
      class="flex items-center gap-2 text-muted"
      data-testid="finding-fix-pending"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="animate-spin"
      />
      {{ rem?.state === 'verifying' || rem?.state === 'proposed' ? t('remediation.fix.verifying') : t('remediation.fix.pending') }}
    </p>
    <p
      v-else-if="view?.task?.status === 'skipped'"
      class="text-muted"
    >
      {{ t('remediation.fix.skipped') }}
    </p>
    <p
      v-else-if="view?.task?.status === 'error' && !rem"
      class="text-muted"
    >
      {{ t('remediation.fix.failed') }}
    </p>
    <template v-if="rem">
      <p v-if="reason">
        {{ reason }}
      </p>
      <ul
        v-if="rem.verification?.new_in_changed_files?.length"
        class="font-mono text-xs"
      >
        <li class="text-muted">
          {{ t('remediation.fix.newFindings') }}
        </li>
        <li
          v-for="(n, i) in rem.verification.new_in_changed_files"
          :key="i"
        >
          {{ n.rule }} · {{ n.path }}{{ n.line ? `:${n.line}` : '' }}
        </li>
      </ul>
      <p v-if="rem.summary">
        {{ rem.summary }}
      </p>
      <div v-if="rem.diff && ['verified', 'open', 'merged', 'closed'].includes(rem.state)">
        <p class="text-xs text-muted">
          {{ t('remediation.fix.diff') }}
        </p>
        <pre
          class="max-h-80 overflow-auto rounded bg-elevated p-2 font-mono text-xs"
          data-testid="finding-fix-diff"
        >{{ rem.diff }}</pre>
      </div>
      <div class="flex flex-wrap items-center gap-2 text-xs text-muted">
        <span v-if="rem.model">{{ t('remediation.fix.mark', { model: `${rem.model}${rem.model_digest ? ` (${rem.model_digest.slice(0, 12)})` : ''}` }) }}</span>
        <UButton
          v-if="rem.pr_url"
          :to="rem.pr_url"
          target="_blank"
          rel="noopener noreferrer"
          size="xs"
          variant="link"
          icon="i-lucide-git-pull-request"
          :label="t('remediation.fix.pr')"
        />
      </div>
    </template>
  </UCard>
</template>
