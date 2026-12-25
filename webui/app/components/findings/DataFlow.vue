<script setup lang="ts">
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.5.1 (Q1) : chemin de la donnée, de l'entrée au point dangereux. Au-delà de
// huit étapes, celles du milieu sont repliées ; le code vient déjà masqué du serveur.
interface Step { kind: 'source' | 'step' | 'call' | 'sink', path: string, line: number, snippet: string }

const props = defineProps<{ steps: Step[] }>()
const { t } = useI18n()

const FOLD_FROM = 8
const EDGE = 3
const open = ref(false)
watch(() => props.steps, () => {
  open.value = false
})

const folded = computed(() => !open.value && props.steps.length > FOLD_FROM)
const files = computed(() => new Set(props.steps.map(s => s.path)).size)
const shown = computed(() => props.steps
  .map((s, i) => ({ ...s, i, newFile: i === 0 || props.steps[i - 1]!.path !== s.path }))
  .filter(s => !folded.value || s.i < EDGE || s.i >= props.steps.length - EDGE))

const DOT: Record<Step['kind'], string> = {
  source: 'bg-warning',
  call: 'bg-primary',
  step: 'bg-accented',
  sink: 'bg-error',
}
</script>

<template>
  <section data-testid="data-flow">
    <h3 class="font-medium">
      {{ t('findings.flow.title') }}
    </h3>
    <p class="mt-1 text-sm text-muted">
      {{ t('findings.flow.help') }}
      <span v-if="files > 1">{{ t('findings.flow.files', { count: files }) }}.</span>
    </p>
    <ol class="mt-3">
      <template
        v-for="s in shown"
        :key="s.i"
      >
        <li
          v-if="folded && s.i === steps.length - EDGE"
          class="border-l border-default pb-3 pl-4 ml-1"
        >
          <UButton
            size="xs"
            variant="soft"
            color="neutral"
            icon="i-lucide-unfold-vertical"
            :label="t('findings.flow.more', { count: steps.length - 2 * EDGE })"
            @click="open = true"
          />
        </li>
        <li
          class="relative ml-1 pl-4"
          :class="s.i === steps.length - 1 ? 'border-l border-transparent' : 'border-l border-default pb-3'"
        >
          <span
            class="absolute -left-1 top-1.5 size-2 rounded-full"
            :class="DOT[s.kind]"
            aria-hidden="true"
          />
          <p class="flex flex-wrap items-baseline gap-x-2 text-xs">
            <span class="font-medium">{{ t(`findings.flow.${s.kind}`) }}</span>
            <span
              class="break-all font-mono"
              :class="s.newFile ? 'text-default' : 'text-muted'"
            >{{ s.newFile ? `${s.path}:${s.line}` : `${t('findings.flow.line')} ${s.line}` }}</span>
          </p>
          <pre
            v-if="s.snippet"
            class="mt-1 overflow-x-auto rounded bg-muted px-2 py-1 font-mono text-xs"
          >{{ s.snippet }}</pre>
        </li>
      </template>
    </ol>
  </section>
</template>
