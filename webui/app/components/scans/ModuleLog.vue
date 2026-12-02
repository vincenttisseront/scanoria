<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Journal d'un module dans la page d'une analyse (1.0.8). Pendant l'analyse :
fin du journal relevée par le runner, relue toutes les 3 secondes et
déroulée jusqu'en bas tant que la personne n'a pas remonté. Analyse
terminée : journal complet copié par le worker (G20). Les secrets sont
déjà masqués côté serveur ; le texte est affiché comme texte seulement.
-->

<script setup lang="ts">
const props = defineProps<{ scanId: string, moduleId: string, live: boolean }>()
const { t } = useI18n()
const { api } = useApi()
const { scanError } = useScanText()

const text = ref<string | null>(null)
const error = ref('')
const loading = ref(true)
const box = ref<HTMLElement | null>(null)
let timer: ReturnType<typeof setInterval> | undefined
let inflight = false
let again = false

async function load() {
  // Une seule lecture à la fois : une réponse lente n'écrase jamais une plus récente.
  if (inflight) {
    again = true
    return
  }
  inflight = true
  const base = `/api/scans/${encodeURIComponent(props.scanId)}/modules/${encodeURIComponent(props.moduleId)}`
  try {
    const el = box.value
    const atBottom = !el || el.scrollHeight - el.scrollTop - el.clientHeight < 24
    const res = await api<string | null | undefined>(`${base}/${props.live ? 'live-log' : 'log'}`)
    text.value = typeof res === 'string' ? res : ''
    error.value = ''
    if (atBottom) {
      await nextTick()
      if (box.value) box.value.scrollTop = box.value.scrollHeight
    }
  }
  catch (err) {
    error.value = scanError(err)
  }
  finally {
    loading.value = false
    inflight = false
    if (again) {
      again = false
      void load()
    }
  }
}

function schedule() {
  clearInterval(timer)
  timer = props.live ? setInterval(() => void load(), 3000) : undefined
}
onMounted(() => {
  void load()
  schedule()
})
watch(() => props.live, () => {
  void load()
  schedule()
})
onBeforeUnmount(() => clearInterval(timer))
</script>

<template>
  <div
    class="mt-2 w-full"
    :data-testid="`module-log-${moduleId}`"
  >
    <p class="mb-1 flex items-center gap-2 text-xs text-muted">
      <UIcon
        v-if="loading"
        name="i-lucide-loader-circle"
        class="size-3 animate-spin"
      />
      {{ live ? t('scans.live.logLive') : t('scans.live.logFinal') }}
    </p>
    <p
      v-if="error"
      class="text-xs text-error"
    >
      {{ error }}
    </p>
    <pre
      v-else
      ref="box"
      class="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-elevated p-2 font-mono text-xs"
    >{{ text || (loading ? '' : t('scans.live.logEmpty')) }}</pre>
  </div>
</template>
