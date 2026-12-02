<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Glossaire intégré : chaque terme de la console expliqué en quelques lignes,
filtrable ; le terme visé par l'ancre est mis en évidence.
-->

<script setup lang="ts">
import { GLOSSARY_TERMS } from '~/utils/glossary'

const { t } = useI18n()
const route = useRoute()
useHead({ title: computed(() => t('glossary.title')) })

const filter = ref('')
const current = computed(() => route.hash.replace(/^#/, ''))
const norm = (s: string) => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase()
const terms = computed(() => GLOSSARY_TERMS
  .map(id => ({ id, term: t(`glossary.terms.${id}.term`), short: t(`glossary.terms.${id}.short`), long: t(`glossary.terms.${id}.long`) }))
  .sort((a, b) => a.term.localeCompare(b.term)))
const shown = computed(() => {
  const q = norm(filter.value.trim())
  return q ? terms.value.filter(x => norm(`${x.term} ${x.short} ${x.long}`).includes(q)) : terms.value
})

onMounted(async () => {
  await nextTick()
  if (current.value) document.getElementById(current.value)?.scrollIntoView({ block: 'center' })
})
</script>

<template>
  <PageShell :title="t('glossary.title')">
    <p class="text-sm text-muted">
      {{ t('glossary.help') }}
    </p>
    <UInput
      v-model="filter"
      icon="i-lucide-search"
      :placeholder="t('glossary.filter')"
      class="w-72"
    />
    <p
      v-if="!shown.length"
      class="text-sm text-muted"
    >
      {{ t('glossary.empty') }}
    </p>
    <dl class="grid gap-3 md:grid-cols-2">
      <div
        v-for="x in shown"
        :id="x.id"
        :key="x.id"
        class="scroll-mt-24 rounded-md border p-3"
        :class="current === x.id ? 'border-primary bg-primary/5' : 'border-default'"
        :data-testid="`term-${x.id}`"
      >
        <dt class="font-semibold">
          {{ x.term }}
        </dt>
        <dd class="mt-1 text-sm">
          {{ x.short }}
        </dd>
        <dd class="mt-1 text-sm text-muted">
          {{ x.long }}
        </dd>
      </div>
    </dl>
  </PageShell>
</template>
