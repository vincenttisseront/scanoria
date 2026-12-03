<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Vincent Tisseront -->
<!--
  « Tester Ollama maintenant » (Système › IA) : test pas à pas fait par le
  service scanoria-ai hors de la file (adresses, TCP, TLS, version, modèles,
  génération minimale), avec la version du service en marche. La console ne
  joint jamais le serveur elle-même (§ 3.5) : elle dépose la demande et suit
  le résultat, avec un indicateur d'attente.
-->
<script setup lang="ts">
interface Step {
  step: 'addresses' | 'tcp' | 'tls' | 'version' | 'tags' | 'generation'
  status: 'ok' | 'fail' | 'skipped' | 'warn'
  ms: number | null
  detail: Record<string, string | number | boolean | null>
}
interface TestState {
  id: string
  state: 'pending' | 'running' | 'not-picked' | 'old-service' | 'done' | 'failed' | 'disabled' | 'error'
  error: string | null
  steps: Step[]
  model: string | null
  service_version: string | null
  version_mismatch: boolean
  created_at: string
  finished_at: string | null
}
interface TestResponse { test: TestState | null, console_version: string | null }

const props = defineProps<{ canRun: boolean }>()
const emit = defineEmits<{ done: [] }>()
const { t, te } = useI18n()
const fmt = useFormat()
const { api, errorMessage } = useApi()
const toast = useToast()

const data = ref<TestResponse | null>(null)
const running = ref(false)
const POLL_MS = 1500
/** Génération minimale : premier mot attendu 3 min au plus, plus les autres étapes. */
const POLL_MAX = 200
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

async function load() {
  try {
    data.value = await api<TestResponse>('/api/ai/connection-test')
  }
  catch {
    data.value = null
  }
}
onMounted(() => void load())

const busy = computed(() => running.value || data.value?.test?.state === 'pending' || data.value?.test?.state === 'running')

async function run() {
  running.value = true
  try {
    await api('/api/ai/connection-test', { method: 'POST', body: {} })
    for (let i = 0; i < POLL_MAX; i++) {
      await load()
      const s = data.value?.test?.state
      if (s && s !== 'pending' && s !== 'running') break
      await sleep(POLL_MS)
    }
    emit('done')
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    running.value = false
  }
}

const icon = (s: Step['status']) => s === 'ok' ? 'i-lucide-circle-check' : s === 'fail' ? 'i-lucide-circle-x' : s === 'warn' ? 'i-lucide-triangle-alert' : 'i-lucide-circle-dashed'
const tone = (s: Step['status']) => s === 'ok' ? 'text-success' : s === 'fail' ? 'text-error' : s === 'warn' ? 'text-warning' : 'text-muted'

function seconds(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return ''
  return ms < 10_000 ? `${ms} ms` : `${Math.round(ms / 1000)} s`
}

/** Code d'échec traduit (étape atteinte, code réseau, statut HTTP), le code brut sinon. */
function codeLabel(code: unknown): string {
  if (typeof code !== 'string' || !code) return ''
  return code.split(' ').map((part) => {
    const [head, rest] = part.startsWith('version:') ? ['version', part.slice(8)] : [null, part]
    const label = rest.split(':').map(p => te(`ai.failure.${p}`) ? t(`ai.failure.${p}`) : p).join(', ')
    return head ? t('ai.failure.versionCheck', { detail: label }) : label
  }).join(' ; ')
}

function stepText(s: Step): string {
  const d = s.detail
  if (s.status === 'skipped') return d.reason ? t(`ai.connectionTest.skipped.${String(d.reason)}`) : t('ai.connectionTest.skippedAfterFailure')
  switch (s.step) {
    case 'addresses':
      return d.addresses ? String(d.addresses) : t('ai.connectionTest.noAddress')
    case 'tcp':
      return s.status === 'ok' ? t('ai.connectionTest.tcpOk', { port: d.port, results: d.results }) : t('ai.connectionTest.tcpFail', { port: d.port, cause: codeLabel(d.code), results: d.results })
    case 'tls':
      if (s.status === 'fail') return t('ai.connectionTest.tlsFail', { cause: codeLabel(d.code) })
      return t(d.verified ? 'ai.connectionTest.tlsOk' : 'ai.connectionTest.tlsUnverified', { protocol: d.protocol ?? '?', subject: d.subject ?? '?', until: d.valid_to ?? '?' })
    case 'version':
      return s.status === 'ok' ? t('ai.connectionTest.versionOk', { version: d.version }) : t('ai.connectionTest.callFail', { cause: codeLabel(d.code) })
    case 'tags':
      if (s.status === 'fail') return t('ai.connectionTest.callFail', { cause: codeLabel(d.code) })
      return d.present === false ? t('ai.connectionTest.modelMissing', { n: d.models, model: d.model }) : t('ai.connectionTest.tagsOk', { n: d.models })
    case 'generation':
      return s.status === 'ok'
        ? t('ai.connectionTest.generationOk', { first: seconds(Number(d.first_word_ms ?? s.ms)) })
        : t('ai.connectionTest.generationFail', { cause: codeLabel(d.code), limit: d.limit_s })
  }
  return ''
}

const verdict = computed(() => {
  const s = data.value?.test?.state
  return s ? t(`ai.connectionTest.state.${s}`) : ''
})
</script>

<template>
  <div class="space-y-3 text-sm">
    <div class="flex flex-wrap items-center gap-3">
      <UButton
        v-if="props.canRun"
        icon="i-lucide-activity"
        :loading="busy"
        :disabled="busy"
        @click="run"
      >
        {{ t('ai.connectionTest.run') }}
      </UButton>
      <span class="text-muted">{{ t('ai.connectionTest.help') }}</span>
    </div>
    <div
      v-if="data?.test"
      class="space-y-2"
    >
      <p
        :class="data.test.state === 'done' ? 'text-success' : busy ? 'text-muted' : 'text-error'"
        role="status"
      >
        {{ verdict }}
        <span
          v-if="data.test.finished_at"
          class="text-muted"
        > · {{ fmt.date(data.test.finished_at) }}</span>
      </p>
      <p
        v-if="data.test.version_mismatch"
        class="text-warning"
      >
        {{ t('ai.connectionTest.versionMismatch', { service: data.test.service_version, console: data.console_version }) }}
      </p>
      <ul
        v-if="data.test.steps.length"
        class="space-y-1"
      >
        <li
          v-for="s in data.test.steps"
          :key="s.step"
          class="flex items-start gap-2"
        >
          <UIcon
            :name="icon(s.status)"
            :class="[tone(s.status), 'mt-0.5 shrink-0']"
          />
          <span>
            <span class="font-medium">{{ t(`ai.connectionTest.steps.${s.step}`) }}</span>
            <span
              v-if="s.ms !== null"
              class="text-muted"
            > ({{ seconds(s.ms) }})</span>
            : {{ stepText(s) }}
          </span>
        </li>
      </ul>
      <p
        v-if="data.test.service_version"
        class="text-muted"
      >
        {{ t('ai.connectionTest.serviceVersion', { version: data.test.service_version }) }}
      </p>
    </div>
  </div>
</template>
