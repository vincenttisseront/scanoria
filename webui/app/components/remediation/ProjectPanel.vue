<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Remédiation d'un projet (0.9) : PR ouvertes par Renovate pour les
dépendances vulnérables (H8) et PR brouillons des correctifs IA vérifiés
(I4), avec leur état. Chaque PR est analysée par l'appliance ; aucune n'est
fusionnée par elle.
-->

<script setup lang="ts">
const props = defineProps<{ projectId: string }>()

interface Remediation {
  id: string
  source: 'renovate' | 'ai-fix' | 'dependabot'
  state: string
  finding_title: string | null
  package: { name?: string, from?: string | null, to?: string | null } | null
  pr_number: number | null
  pr_url: string | null
  error: string | null
  updated_at: string
}

const { t } = useI18n()
const { api, errorToast } = useApi()
const session = useSession()
const toast = useToast()
const items = ref<Remediation[]>([])
const loading = ref(false)
const running = ref(false)

async function load() {
  loading.value = true
  try {
    items.value = (await api<{ remediations: Remediation[] }>(`/api/projects/${encodeURIComponent(props.projectId)}/remediations`)).remediations
  }
  catch (err) {
    toast.add(errorToast(err))
  }
  finally {
    loading.value = false
  }
}

async function runRenovate() {
  running.value = true
  try {
    await api(`/api/projects/${encodeURIComponent(props.projectId)}/remediations/renovate`, { method: 'POST' })
    toast.add({ title: t('remediation.project.queued'), color: 'success' })
  }
  catch (err) {
    toast.add(errorToast(err))
  }
  finally {
    running.value = false
  }
}

const SOURCE_KEY = { 'renovate': 'renovate', 'ai-fix': 'aiFix', 'dependabot': 'dependabot' } as const

function label(r: Remediation): string {
  if (r.source !== 'ai-fix' && r.package?.name) {
    return t('remediation.project.upgrade', { name: r.package.name, from: r.package.from ?? '?', to: r.package.to ?? '?' })
  }
  return r.finding_title ?? r.id.slice(0, 8)
}

onMounted(load)
</script>

<template>
  <UCard data-testid="remediation-panel">
    <template #header>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2 class="font-semibold">
          {{ t('remediation.project.title') }}
        </h2>
        <UButton
          v-if="session.can('operator')"
          size="sm"
          variant="soft"
          icon="i-lucide-refresh-cw"
          :loading="running"
          :label="running ? t('remediation.project.running') : t('remediation.project.run')"
          data-testid="remediation-run"
          @click="runRenovate"
        />
      </div>
    </template>
    <p class="mb-3 text-sm text-muted">
      {{ t('remediation.project.help') }}
    </p>
    <div
      v-if="loading && !items.length"
      class="flex items-center gap-2 text-sm text-muted"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="animate-spin"
      />
      {{ t('app.loading') }}
    </div>
    <p
      v-else-if="!items.length"
      class="text-sm text-muted"
    >
      {{ t('remediation.project.empty') }}
    </p>
    <ul
      v-else
      class="divide-y divide-default text-sm"
    >
      <li
        v-for="r in items"
        :key="r.id"
        class="flex flex-wrap items-center justify-between gap-2 py-2"
        data-testid="remediation-row"
      >
        <span class="flex items-center gap-2">
          <UBadge
            variant="subtle"
            :color="r.source === 'ai-fix' ? 'primary' : 'neutral'"
            :label="t(`remediation.project.${SOURCE_KEY[r.source]}`)"
          />
          <span>{{ label(r) }}</span>
        </span>
        <span class="flex items-center gap-2">
          <UBadge
            variant="outline"
            :label="t(`remediation.fix.states.${r.state}`)"
          />
          <UButton
            v-if="r.pr_url && r.pr_number"
            :to="r.pr_url"
            target="_blank"
            rel="noopener noreferrer"
            size="xs"
            variant="link"
            icon="i-lucide-git-pull-request"
            :label="t('remediation.project.pr', { number: r.pr_number })"
          />
        </span>
      </li>
    </ul>
  </UCard>
</template>
