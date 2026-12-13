<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Résumé de veille de la semaine (1.3.6, W18), en tête du fil de la page
Veille : faits de la semaine écoulée calculés sans IA (avis apparus et à haut
risque, projets touchés, alertes immédiates, corrigés, haut risque encore
ouvert, avis retirés, bases trop anciennes), avis les plus risqués de la
semaine, puis le résumé rédigé par l'IA s'il existe (cadre commun : mention
« proposé par IA », modèle et empreinte, retour 👍/👎). Rien ne s'affiche avant
la première semaine. Lecture seule.
-->

<script setup lang="ts">
interface Advisory {
  key: string
  title: string
  severity: string
  risk: string[]
  kev: boolean
  project_count: number
  projects: { slug: string, name: string }[]
  components: string[]
}
interface Facts {
  advisories_new: number
  advisories_new_high_risk: number
  projects_touched: number
  alerts: number
  fixed: number
  open_advisories: number
  open_high_risk: number
  withdrawn: number
  stale_sources: string[]
}
interface Digest {
  id: string
  week: string
  period_start: string
  period_end: string
  data: { facts: Facts, top: Advisory[], truncated: boolean }
}

const { t } = useI18n()
const { api } = useApi()
const fmt = useFormat()

const digest = ref<Digest | null>(null)
const loading = ref(false)

async function load() {
  loading.value = true
  try {
    digest.value = (await api<{ digest: Digest | null }>('/api/veille/digest')).digest
  }
  catch {
    // Le fil reste utilisable sans le résumé.
    digest.value = null
  }
  finally {
    loading.value = false
  }
}
onMounted(load)

const FACTS = ['advisories_new', 'advisories_new_high_risk', 'projects_touched', 'alerts', 'fixed', 'open_high_risk', 'withdrawn'] as const
const facts = computed(() => {
  const f = digest.value?.data.facts
  return f ? FACTS.map(k => ({ key: k, value: f[k] })) : []
})
// Fin exclusive : le dernier jour couvert est la veille de period_end.
const lastDay = (iso: string) => new Date(Date.parse(iso) - 1).toISOString()
</script>

<template>
  <div
    v-if="loading && !digest"
    class="flex items-center gap-2 text-sm text-muted"
  >
    <UIcon
      name="i-lucide-loader-circle"
      class="size-4 animate-spin"
    />
    {{ t('app.loading') }}
  </div>
  <UCard
    v-else-if="digest"
    data-testid="veille-digest"
  >
    <template #header>
      <div class="flex flex-wrap items-baseline justify-between gap-2">
        <h2 class="font-semibold">
          {{ t('veille.digest.title', { week: digest.week }) }}
        </h2>
        <span class="text-xs text-muted">
          {{ t('veille.digest.period', { from: fmt.date(digest.period_start), to: fmt.date(lastDay(digest.period_end)) }) }}
        </span>
      </div>
    </template>
    <div class="space-y-3 text-sm">
      <dl class="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
        <div
          v-for="f in facts"
          :key="f.key"
          :data-testid="`veille-digest-${f.key}`"
        >
          <dt class="text-xs text-muted">
            {{ t(`veille.digest.facts.${f.key}`) }}
          </dt>
          <dd class="text-lg font-semibold">
            {{ f.value }}
          </dd>
        </div>
      </dl>
      <p
        v-if="digest.data.facts.stale_sources.length"
        class="text-warning"
        data-testid="veille-digest-stale"
      >
        {{ t('veille.digest.stale', { list: digest.data.facts.stale_sources.join(', ') }) }}
      </p>
      <p
        v-if="digest.data.truncated"
        class="text-xs text-muted"
      >
        {{ t('veille.digest.truncated') }}
      </p>
      <div v-if="digest.data.top.length">
        <h3 class="text-xs font-semibold uppercase text-muted">
          {{ t('veille.digest.top') }}
        </h3>
        <ul class="mt-1 divide-y divide-default">
          <li
            v-for="a in digest.data.top"
            :key="a.key"
            class="flex flex-wrap items-center gap-2 py-1.5"
            :data-testid="`veille-digest-advisory-${a.key}`"
          >
            <FindingsSeverityBadge :severity="a.severity" />
            <span class="font-mono text-xs">{{ a.key }}</span>
            <span>{{ a.title }}</span>
            <UBadge
              v-for="r in a.risk"
              :key="r"
              color="error"
              variant="subtle"
              size="sm"
              :label="t(`veille.reasons.${r}`)"
            />
            <span class="text-xs text-muted">
              {{ t('veille.digest.projects', { n: a.project_count, list: a.projects.map(p => p.name).join(', ') }) }}
            </span>
          </li>
        </ul>
      </div>
      <p
        v-else
        class="text-muted"
      >
        {{ t('veille.digest.quiet') }}
      </p>
      <AiTaskPanel
        kind="summarize-veille"
        :subject-id="digest.id"
        :title="t('veille.digest.aiTitle')"
        icon="i-lucide-notebook-text"
        :askable="false"
        compact
      >
        <template #default="{ output }">
          <div
            class="space-y-2"
            data-testid="veille-digest-ai"
          >
            <p class="font-medium">
              {{ output.headline }}
            </p>
            <p>{{ output.week_summary }}</p>
            <ol
              v-if="Array.isArray(output.actions) && output.actions.length"
              class="list-decimal space-y-1 ps-5"
            >
              <li
                v-for="(x, i) in (output.actions as string[])"
                :key="i"
              >
                {{ x }}
              </li>
            </ol>
          </div>
        </template>
      </AiTaskPanel>
    </div>
  </UCard>
</template>
