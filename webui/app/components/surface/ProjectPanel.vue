<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Surface d'attaque d'un projet (0.10, I22) : cartographie statique du dernier
commit analysé (frameworks, routes HTTP, opérations OpenAPI, ports,
formulaires), relevée sans rien exécuter, puis propositions de l'IA (cibles,
chemins, profil, scénarios K10) si le connecteur est actif. Ce ne sont que
des propositions : « Déclarer cette cible » ouvre la modale des cibles DAST,
pré-remplie, et rien n'est enregistré sans le clic d'un administrateur.
-->

<script setup lang="ts">
const props = defineProps<{ projectId: string }>()

interface Route { method: string, path: string, framework: string, file: string, line: number }
interface Entry { kind: string, port: number | null, framework: string | null, file: string, line: number }
interface Form { method: string, action: string | null, fields: string[], file: string, line: number }
interface Operation { method: string, path: string, operation_id: string | null, file: string, line: number }
interface Proposal { label: string, kind: 'web' | 'api' | 'llm', port: number | null, base_path: string, reason: string }
interface View {
  surface: {
    id: string
    commit_sha: string
    created_at: string
    data: {
      languages: string[]
      frameworks: { name: string, language: string | null, files: number }[]
      routes: Route[]
      entrypoints: Entry[]
      forms: Form[]
      openapi: Operation[]
      llm_hint: boolean
      totals: { routes: number, entrypoints: number, forms: number, openapi: number }
      truncated: boolean
    }
  } | null
  ai: {
    connector: boolean
    opt_out: boolean
    status: 'none' | 'queued' | 'running' | 'done' | 'error' | 'skipped'
    output: {
      summary: string
      targets: Proposal[]
      paths: { method: string, path: string, priority: 'high' | 'medium' | 'low', reason: string }[]
      profile: { modules: string[], reason: string }
      scenarios: { title: string, goal: string }[]
    } | null
    model: string | null
    model_digest: string | null
  }
  targets: { id: string, name: string, url: string, state: string, kind: string, created_via: string }[]
}

const SHOWN = 50
const { t } = useI18n()
const { api, errorMessage } = useApi()
const session = useSession()
const toast = useToast()
const view = ref<View | null>(null)
const loading = ref(false)
const asking = ref(false)
const showAll = ref(false)

async function load() {
  loading.value = true
  try {
    view.value = await api<View>(`/api/projects/${encodeURIComponent(props.projectId)}/surface`)
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}

let timer: ReturnType<typeof setInterval> | null = null
onMounted(() => {
  void load()
  // Propositions en cours de calcul : rafraîchies sans recharger la page.
  timer = setInterval(() => {
    if (view.value && ['queued', 'running'].includes(view.value.ai.status)) void load()
  }, 15_000)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
})

async function ask() {
  asking.value = true
  try {
    await api(`/api/projects/${encodeURIComponent(props.projectId)}/surface/proposals`, { method: 'POST' })
    toast.add({ title: t('surface.asked'), color: 'success' })
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    asking.value = false
  }
}

const data = computed(() => view.value?.surface?.data ?? null)
const routes = computed(() => (showAll.value ? data.value?.routes : data.value?.routes.slice(0, SHOWN)) ?? [])
const ports = computed(() => [...new Set((data.value?.entrypoints ?? []).map(e => e.port).filter((p): p is number => p !== null))].sort((a, b) => a - b))
const model = computed(() => {
  const a = view.value?.ai
  return a?.model ? `${a.model}${a.model_digest ? ` (${a.model_digest.slice(0, 19)})` : ''}` : '?'
})
const priorityColor = (p: string) => (p === 'high' ? 'error' : p === 'medium' ? 'warning' : 'neutral')

// Déclaration : modale du chantier A (administrateur), pré-remplie, jamais enregistrée sans lui.
const declareOpen = ref(false)
const prefill = ref<{ name?: string, url?: string, projectId?: string, llmApp?: boolean }>({})
function slug(label: string): string {
  const s = label.toLowerCase().normalize('NFD').replace(/[^a-z0-9]+/g, '-')
  let out = s
  while (out.startsWith('-')) out = out.slice(1)
  while (out.endsWith('-')) out = out.slice(0, -1)
  return (out || 'cible').slice(0, 40)
}
function declare(p: Proposal) {
  prefill.value = { name: slug(p.label), projectId: props.projectId, llmApp: p.kind === 'llm' }
  declareOpen.value = true
}
</script>

<template>
  <UCard data-testid="surface-panel">
    <template #header>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2 class="font-semibold">
          {{ t('surface.title') }}
        </h2>
        <UButton
          v-if="session.can('operator') && view?.surface && view.ai.connector && !view.ai.opt_out"
          size="sm"
          variant="soft"
          icon="i-lucide-sparkles"
          :loading="asking"
          :label="asking ? t('surface.asking') : t('surface.ask')"
          data-testid="surface-ask"
          @click="ask"
        />
      </div>
    </template>
    <p class="mb-3 text-sm text-muted">
      {{ t('surface.help') }}
    </p>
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
    <p
      v-else-if="!data"
      class="text-sm text-muted"
      data-testid="surface-empty"
    >
      {{ t('surface.empty') }}
    </p>
    <div
      v-else
      class="space-y-4 text-sm"
    >
      <section class="space-y-2">
        <div class="flex flex-wrap items-center gap-2">
          <span class="text-muted">{{ t('surface.commit', { sha: view!.surface!.commit_sha.slice(0, 12) }) }}</span>
          <UBadge
            v-for="f in data.frameworks"
            :key="`${f.name}-${f.language}`"
            variant="subtle"
            color="neutral"
            :label="f.name"
          />
          <UBadge
            v-if="data.llm_hint"
            variant="subtle"
            color="info"
            :label="t('surface.llmHint')"
          />
        </div>
        <p data-testid="surface-totals">
          {{ t('surface.totals', { routes: data.totals.routes, openapi: data.totals.openapi, forms: data.totals.forms, ports: ports.length ? ports.join(', ') : '—' }) }}
        </p>
        <UAlert
          v-if="data.truncated"
          color="warning"
          variant="subtle"
          icon="i-lucide-scissors"
          :title="t('surface.truncated')"
        />
      </section>

      <section
        v-if="data.routes.length || data.openapi.length"
        class="space-y-1"
      >
        <h3 class="font-medium">
          {{ t('surface.routes') }}
        </h3>
        <ul class="divide-y divide-default">
          <li
            v-for="r in routes"
            :key="`${r.method}-${r.path}-${r.file}-${r.line}`"
            class="flex flex-wrap items-center gap-2 py-1"
            data-testid="surface-route"
          >
            <UBadge
              variant="outline"
              :label="r.method"
            />
            <span class="font-mono">{{ r.path }}</span>
            <span class="text-muted">{{ r.framework }} · {{ r.file }}:{{ r.line }}</span>
          </li>
          <li
            v-for="o in data.openapi.slice(0, SHOWN)"
            :key="`oa-${o.method}-${o.path}-${o.file}`"
            class="flex flex-wrap items-center gap-2 py-1"
          >
            <UBadge
              variant="outline"
              color="info"
              :label="o.method"
            />
            <span class="font-mono">{{ o.path }}</span>
            <span class="text-muted">OpenAPI · {{ o.file }}</span>
          </li>
        </ul>
        <UButton
          v-if="data.routes.length > SHOWN"
          size="xs"
          variant="link"
          :label="showAll ? t('surface.less') : t('surface.more', { n: data.routes.length - SHOWN })"
          @click="showAll = !showAll"
        />
      </section>

      <section
        v-if="data.forms.length"
        class="space-y-1"
      >
        <h3 class="font-medium">
          {{ t('surface.forms') }}
        </h3>
        <ul>
          <li
            v-for="f in data.forms.slice(0, SHOWN)"
            :key="`${f.file}-${f.line}`"
            class="flex flex-wrap items-center gap-2"
          >
            <UBadge
              variant="outline"
              :label="f.method"
            />
            <span class="font-mono">{{ f.action ?? t('surface.samePage') }}</span>
            <span class="text-muted">{{ f.fields.join(', ') }} · {{ f.file }}:{{ f.line }}</span>
          </li>
        </ul>
      </section>

      <section
        class="space-y-2 border-t border-default pt-3"
        data-testid="surface-ai"
      >
        <h3 class="font-medium">
          {{ t('surface.proposals') }}
        </h3>
        <p
          v-if="!view!.ai.connector"
          class="text-muted"
        >
          {{ t('surface.noConnector') }}
        </p>
        <p
          v-else-if="view!.ai.opt_out"
          class="text-muted"
        >
          {{ t('surface.optOut') }}
        </p>
        <div
          v-else-if="view!.ai.status === 'queued' || view!.ai.status === 'running'"
          class="flex items-center gap-2 text-muted"
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="animate-spin"
          />
          {{ t('surface.computing') }}
        </div>
        <p
          v-else-if="!view!.ai.output"
          class="text-muted"
        >
          {{ view!.ai.status === 'error' || view!.ai.status === 'skipped' ? t('surface.aiError') : t('surface.noProposal') }}
        </p>
        <template v-else>
          <p class="text-xs text-muted">
            {{ t('surface.aiMark', { model }) }}
          </p>
          <p class="whitespace-pre-line">
            {{ view!.ai.output.summary }}
          </p>
          <ul class="space-y-2">
            <li
              v-for="(p, i) in view!.ai.output.targets"
              :key="i"
              class="flex flex-wrap items-start justify-between gap-2 rounded border border-default p-2"
              data-testid="surface-target"
            >
              <div class="space-y-0.5">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-medium">{{ p.label }}</span>
                  <UBadge
                    variant="subtle"
                    :label="t(`surface.kind.${p.kind}`)"
                  />
                  <span
                    v-if="p.port"
                    class="text-muted"
                  >{{ t('surface.port', { port: p.port }) }}</span>
                  <span class="font-mono text-muted">{{ p.base_path }}</span>
                </div>
                <p class="text-muted">
                  {{ p.reason }}
                </p>
              </div>
              <UButton
                v-if="session.can('admin')"
                size="xs"
                variant="soft"
                icon="i-lucide-shield-plus"
                :label="t('surface.declare')"
                data-testid="surface-declare"
                @click="declare(p)"
              />
            </li>
          </ul>
          <div
            v-if="view!.ai.output.paths.length"
            class="space-y-1"
          >
            <h4 class="font-medium">
              {{ t('surface.paths') }}
            </h4>
            <div
              v-for="p in view!.ai.output.paths"
              :key="`${p.method}-${p.path}`"
              class="flex flex-wrap items-center gap-2"
            >
              <UBadge
                :color="priorityColor(p.priority)"
                variant="subtle"
                :label="t(`surface.priority.${p.priority}`)"
              />
              <span class="font-mono">{{ p.method }} {{ p.path }}</span>
              <span class="text-muted">{{ p.reason }}</span>
            </div>
          </div>
          <p>
            <span class="font-medium">{{ t('surface.profile') }}</span>
            {{ view!.ai.output.profile.modules.join(', ') }} · {{ t('surface.passive') }}
            <span class="text-muted">— {{ view!.ai.output.profile.reason }}</span>
          </p>
          <div
            v-if="view!.ai.output.scenarios.length"
            class="space-y-1"
          >
            <h4 class="font-medium">
              {{ t('surface.scenarios') }}
            </h4>
            <p
              v-for="(s, i) in view!.ai.output.scenarios"
              :key="i"
            >
              <span class="font-medium">{{ s.title }}</span> — {{ s.goal }}
            </p>
          </div>
        </template>
      </section>

      <section
        v-if="view!.targets.length"
        class="space-y-1"
      >
        <h3 class="font-medium">
          {{ t('surface.declared') }}
        </h3>
        <div
          v-for="x in view!.targets"
          :key="x.id"
          class="flex flex-wrap items-center gap-2"
        >
          <span class="font-mono">{{ x.name }}</span>
          <span class="text-muted">{{ x.url }}</span>
          <UBadge
            variant="subtle"
            :color="x.state === 'active' ? 'success' : 'neutral'"
            :label="t(`surface.targetState.${x.state}`)"
          />
          <UBadge
            v-if="x.kind === 'ephemeral'"
            variant="outline"
            :label="t('surface.ephemeral')"
          />
        </div>
      </section>
    </div>
    <DastTargetModal
      v-if="session.can('admin')"
      v-model:open="declareOpen"
      :prefill="prefill"
      created-via="surface"
      @created="load"
    />
  </UCard>
</template>
