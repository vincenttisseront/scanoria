<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Contre-expertise (1.6.12, Q8) sur la fiche d'un résultat de code : ce qui
pourrait le réfuter, ce qui pourrait le prouver, et la conclusion. Suggestion
seulement : ce composant n'appelle jamais l'API de tri.
-->

<script setup lang="ts">
import type { CounterReview, CounterSide } from '#shared/counter-review'

defineProps<{ findingId: string }>()
const { t } = useI18n()

const COLORS = { 'check': 'warning', 'likely-real': 'error', 'likely-false-positive': 'success' } as const
const review = (o: unknown) => o as CounterReview
const sides = (o: unknown): { key: 'refute' | 'prove', side: CounterSide }[] => [{ key: 'refute', side: review(o).refute }, { key: 'prove', side: review(o).prove }]
</script>

<template>
  <AiTaskPanel
    kind="counter-review"
    api-path="/api/ai/counter-review"
    :subject-id="findingId"
    :title="t('ai.counter.title')"
    :ask-label="t('ai.counter.ask')"
    icon="i-lucide-swords"
    :feedback="false"
    compact
  >
    <template #default="{ output }">
      <div
        class="space-y-3"
        data-testid="counter-review"
      >
        <div class="flex flex-wrap items-center gap-2">
          <UBadge
            :color="COLORS[review(output).conclusion]"
            variant="subtle"
            :label="t(`ai.counter.conclusions.${review(output).conclusion}`)"
          />
          <span class="text-xs text-muted">{{ t(review(output).disagreement ? `ai.counter.disagreement.${review(output).disagreement}` : 'ai.counter.agree') }}</span>
        </div>
        <div class="grid gap-3 sm:grid-cols-2">
          <div
            v-for="{ key, side } in sides(output)"
            :key="key"
            class="min-w-0 space-y-1"
            :data-testid="`counter-${key}`"
          >
            <p class="font-medium">
              {{ t(`ai.counter.${key}.${side.holds ? 'yes' : 'no'}`) }}
            </p>
            <p class="break-words">
              {{ side.summary }}
            </p>
            <ul
              v-if="side.evidence.length"
              class="space-y-1"
            >
              <li
                v-for="(e, i) in side.evidence"
                :key="i"
              >
                <code class="block overflow-x-auto rounded bg-elevated px-2 py-1 text-xs whitespace-pre">{{ e.quote }}</code>
                <span class="text-xs text-muted">{{ e.explanation }}</span>
              </li>
            </ul>
            <p
              v-if="side.downgraded"
              class="text-xs text-muted"
            >
              {{ t('ai.counter.downgraded') }}
            </p>
            <p
              v-if="side.missing"
              class="text-xs text-muted"
            >
              {{ t('ai.counter.missing', { what: side.missing }) }}
            </p>
            <AiFeedback
              :task-id="side.task_id"
              :initial="side.feedback"
            />
          </div>
        </div>
        <p class="text-xs text-muted">
          {{ t('ai.triage.help') }}
          <a
            href="/findings/counter-review"
            class="underline"
          >{{ t('ai.counter.all') }}</a>
        </p>
      </div>
    </template>
  </AiTaskPanel>
</template>
