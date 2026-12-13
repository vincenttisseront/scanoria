<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Chemins d'attaque d'un résultat (P2), dans sa fiche : route HTTP d'entrée,
garde d'authentification vue ou non dans le fichier de la route, puis les
fichiers reliés par les imports internes jusqu'au fichier du résultat ou à
l'import de son composant (GET /api/findings/:id/attack-paths) ; et les
chaînes toxiques C1–C6 que porte le résultat (P3). Présomption statique,
calculée sans IA : lecture seule ; une chaîne n'entre dans le verdict que si
la règle critical_chains_block du gate est activée.
-->

<script setup lang="ts">
const props = defineProps<{ findingId: string }>()

const { t } = useI18n()
const { api } = useApi()

interface Entry { method: string, route: string, file: string, line: number, framework: string, auth: 'seen' | 'not-seen' | null, others: number }
interface AttackPath { rank: number, kind: 'sink' | 'dependency', entry: Entry, chain: string[], target: string }
interface Out {
  scan_id: string | null
  coverage: { graph: boolean, entries: number, truncated: boolean } | null
  paths: AttackPath[]
  chains?: { chain: string, evidence: Record<string, unknown> }[]
}

const data = ref<Out | null>(null)
const loading = ref(false)
const failed = ref(false)

let seq = 0
watch(() => props.findingId, async (id) => {
  const mine = ++seq
  data.value = null
  failed.value = false
  loading.value = true
  try {
    const out = await api<Out>(`/api/findings/${encodeURIComponent(id)}/attack-paths`)
    if (mine === seq) data.value = out
  }
  catch {
    if (mine === seq) failed.value = true
  }
  finally {
    if (mine === seq) loading.value = false
  }
}, { immediate: true })

const visible = computed(() => loading.value || failed.value || !!data.value?.coverage || !!data.value?.chains?.length)
/** Preuve d'une chaîne, champ par champ, en texte (jamais de HTML). */
function evidenceText(e: Record<string, unknown>): string {
  return Object.entries(e)
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `${k} : ${Array.isArray(v) ? v.join(', ') : String(v)}`)
    .join(' · ')
    .slice(0, 600)
}
const authColor = (a: Entry['auth']) => (a === 'not-seen' ? 'error' : a === 'seen' ? 'success' : 'neutral')
const authLabel = (a: Entry['auth']) => t(`critical.paths.auth.${a ?? 'unknown'}`)
</script>

<template>
  <section
    v-if="visible"
    data-slot="attack-paths"
    class="space-y-2"
    :aria-busy="loading ? 'true' : undefined"
  >
    <div class="flex items-center gap-2">
      <UIcon
        name="i-lucide-route"
        class="size-4 text-muted"
      />
      <h3 class="text-sm font-medium">
        {{ t('critical.paths.title') }}
      </h3>
    </div>

    <div
      v-if="loading"
      class="space-y-2"
    >
      <UProgress
        size="xs"
        animation="carousel"
        :aria-label="t('critical.paths.loading')"
      />
      <USkeleton class="h-16 w-full" />
    </div>

    <UAlert
      v-else-if="failed"
      color="warning"
      variant="subtle"
      icon="i-lucide-triangle-alert"
      :title="t('critical.paths.failed')"
    />

    <template v-else-if="data">
      <ul
        v-if="data.chains?.length"
        class="space-y-1"
        data-slot="attack-chains"
      >
        <li
          v-for="c in data.chains"
          :key="c.chain"
          class="space-y-0.5 rounded-md border border-error/40 bg-error/5 p-2 text-xs"
          :data-chain="c.chain"
        >
          <div class="flex flex-wrap items-center gap-1.5">
            <UBadge
              size="sm"
              color="error"
              variant="subtle"
              :label="c.chain"
            />
            <span class="font-medium">{{ t(`critical.chains.name.${c.chain}`) }}</span>
          </div>
          <p class="text-muted">
            {{ t(`critical.chains.desc.${c.chain}`) }}
          </p>
          <p class="break-all font-mono text-dimmed">
            {{ evidenceText(c.evidence) }}
          </p>
        </li>
      </ul>
      <p
        v-if="!data.paths.length && data.coverage"
        data-slot="attack-paths-none"
        class="text-sm text-muted"
      >
        {{ t('critical.paths.none', { count: data.coverage?.entries ?? 0 }) }}
      </p>
      <ol
        v-else-if="data.paths.length"
        class="space-y-2"
      >
        <li
          v-for="p in data.paths"
          :key="p.rank"
          data-slot="attack-path"
          class="space-y-1 rounded-md border border-default bg-elevated/40 p-2 text-xs"
        >
          <div class="flex flex-wrap items-center gap-1.5">
            <UBadge
              size="sm"
              variant="subtle"
              color="neutral"
              class="font-mono"
            >
              {{ p.entry.method }}
            </UBadge>
            <code class="break-all font-medium text-highlighted">{{ p.entry.route }}</code>
            <UBadge
              size="sm"
              variant="subtle"
              :color="authColor(p.entry.auth)"
              :data-auth="p.entry.auth ?? 'unknown'"
            >
              {{ authLabel(p.entry.auth) }}
            </UBadge>
          </div>
          <ol
            class="flex flex-wrap items-center gap-1 text-muted"
            :aria-label="t('critical.paths.chain')"
          >
            <li
              v-for="(file, i) in p.chain"
              :key="i"
              class="flex items-center gap-1"
            >
              <UIcon
                v-if="i > 0"
                name="i-lucide-arrow-right"
                class="size-3"
                aria-hidden="true"
              />
              <code class="break-all">{{ i === 0 ? `${file}:${p.entry.line}` : file }}</code>
            </li>
            <li
              v-if="p.kind === 'dependency'"
              class="flex items-center gap-1"
            >
              <UIcon
                name="i-lucide-arrow-right"
                class="size-3"
                aria-hidden="true"
              />
              <code class="break-all text-error">{{ p.target }}</code>
            </li>
          </ol>
        </li>
      </ol>
      <p
        v-if="data.coverage && !data.coverage.graph"
        class="text-xs text-muted"
        data-slot="attack-paths-nograph"
      >
        {{ t('critical.paths.noGraph') }}
      </p>
      <p
        v-else-if="data.coverage?.truncated"
        class="text-xs text-muted"
      >
        {{ t('critical.paths.truncated') }}
      </p>
      <p class="text-xs text-dimmed">
        {{ t('critical.paths.hint') }}
      </p>
    </template>
  </section>
</template>
