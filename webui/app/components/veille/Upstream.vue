<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Notes de version amont (1.3.5, W10), dans la page Veille : releases des
dépendances directes (dépôt github.com déclaré par le registre) dont les
notes parlent de sécurité, d'après une détection par mots-clés sans IA ;
projets qui utilisent une version publiée avant la release. Si le connecteur
IA est actif, la lecture de l'IA (« correctif de sécurité probable ») est
affichée, marquée IA. Les textes viennent de GitHub : jamais affichés comme
HTML. Indicateur d'attente pendant le chargement.
-->

<script setup lang="ts">
const props = defineProps<{ projectId?: string }>()

interface Release {
  repo: string
  tag: string
  subject: string | null
  title: string
  url: string
  published_at: string
  keywords: string[]
  advisory_ids: string[]
  excerpt: string
  projects: { id: string, slug: string, name: string, component: string, versions: string[], behind: boolean | null }[]
}
interface Page { generated_at: string, days: number, truncated: boolean, items: Release[] }

const { t, te } = useI18n()
const { api, errorMessage } = useApi()
const fmt = useFormat()

const days = ref('90')
const daysItems = computed(() => ['30', '90', '365'].map(d => ({ label: t('veille.filters.days', { days: d }), value: d })))
const data = ref<Page | null>(null)
const loading = ref(false)
const error = ref<string | null>(null)
let seq = 0

async function load() {
  const mine = ++seq
  loading.value = true
  error.value = null
  try {
    const query: Record<string, string> = { days: days.value }
    if (props.projectId) query.project_id = props.projectId
    const r = await api<Page>('/api/veille/upstream', { query })
    if (mine === seq) data.value = r
  }
  catch (err) {
    if (mine === seq) error.value = errorMessage(err)
  }
  finally {
    if (mine === seq) loading.value = false
  }
}
watch(days, load)
onMounted(load)

/** Lien de release : github.com seulement (déjà contrôlé à l'import). */
const releaseUrl = (u: string) => (/^https:\/\/github\.com\/\S+$/.test(u) ? u : null)
const keywordLabel = (k: string) => (te(`veille.upstream.keywords.${k}`) ? t(`veille.upstream.keywords.${k}`) : k)
const behindCount = (r: Release) => r.projects.filter(p => p.behind === true).length
const VERDICT_COLOR: Record<string, 'error' | 'neutral' | 'warning'> = { 'security-fix': 'error', 'not-security': 'neutral', 'unclear': 'warning' }
</script>

<template>
  <div
    class="space-y-3"
    data-testid="veille-upstream"
    :aria-busy="loading ? 'true' : undefined"
  >
    <p class="text-sm text-muted">
      {{ t('veille.upstream.help') }}
    </p>
    <UFormField
      :label="t('veille.filters.period')"
      class="max-w-xs"
    >
      <USelect
        v-model="days"
        :items="daysItems"
        class="w-full"
        data-testid="veille-upstream-days"
      />
    </UFormField>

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

    <template v-if="data">
      <UCard v-if="!data.items.length">
        <p
          class="text-sm text-muted"
          data-testid="veille-upstream-empty"
        >
          {{ t('veille.upstream.empty') }}
        </p>
      </UCard>
      <UCard
        v-for="r in data.items"
        :key="`${r.repo}@${r.tag}`"
        :data-testid="`veille-upstream-${r.repo}@${r.tag}`"
      >
        <template #header>
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h3 class="font-semibold break-all">
              <span class="font-mono text-sm">{{ r.repo.replace(/^github\.com\//, '') }}</span>
              · {{ r.title }}
            </h3>
            <span class="text-xs text-muted">{{ fmt.date(r.published_at) }}</span>
          </div>
        </template>
        <div class="space-y-2 text-sm">
          <div class="flex flex-wrap gap-1">
            <UBadge
              v-for="k in r.keywords"
              :key="k"
              color="warning"
              variant="subtle"
              size="sm"
              :data-testid="`veille-upstream-keyword-${k}`"
            >
              {{ keywordLabel(k) }}
            </UBadge>
            <UBadge
              v-for="id in r.advisory_ids"
              :key="id"
              color="neutral"
              variant="outline"
              size="sm"
              class="font-mono"
            >
              {{ id }}
            </UBadge>
          </div>
          <p
            v-if="r.excerpt"
            class="whitespace-pre-line text-xs text-muted line-clamp-4"
          >
            {{ r.excerpt }}
          </p>
          <p class="text-xs">
            <template v-if="behindCount(r)">
              {{ t('veille.upstream.behind', { n: behindCount(r) }) }}
            </template>
            <template v-else>
              {{ t('veille.upstream.upToDate') }}
            </template>
          </p>
          <ul class="space-y-1 text-xs">
            <li
              v-for="p in r.projects"
              :key="p.id"
              class="flex flex-wrap items-center gap-2"
            >
              <NuxtLink
                :to="`/projects/${p.id}`"
                class="font-medium hover:underline"
              >{{ p.name }}</NuxtLink>
              <span class="font-mono">{{ p.component }}<template v-if="p.versions.length">@{{ p.versions.join(', ') }}</template></span>
              <UBadge
                v-if="p.behind === true"
                color="warning"
                variant="subtle"
                size="sm"
              >
                {{ t('veille.upstream.older') }}
              </UBadge>
              <span
                v-else-if="p.behind === null"
                class="text-muted"
              >{{ t('veille.upstream.unknownDate') }}</span>
            </li>
          </ul>
          <a
            v-if="releaseUrl(r.url)"
            :href="releaseUrl(r.url)!"
            target="_blank"
            rel="noopener noreferrer"
            class="text-xs text-primary hover:underline"
          >{{ t('veille.upstream.open') }}</a>
          <AiTaskPanel
            v-if="r.subject"
            kind="upstream-release"
            :subject-id="r.subject"
            :title="t('veille.upstream.aiTitle')"
            icon="i-lucide-file-search"
            compact
          >
            <template #default="{ output }">
              <div
                class="space-y-1"
                data-testid="veille-upstream-ai"
              >
                <UBadge
                  :color="VERDICT_COLOR[String(output.verdict)] ?? 'neutral'"
                  variant="subtle"
                  size="sm"
                  :label="t(`veille.upstream.verdict.${String(output.verdict)}`)"
                />
                <p class="text-xs">
                  {{ output.summary }}
                </p>
              </div>
            </template>
          </AiTaskPanel>
        </div>
      </UCard>
      <p
        v-if="data.truncated"
        class="text-xs text-muted"
      >
        {{ t('veille.upstream.truncated') }}
      </p>
    </template>
  </div>
</template>
