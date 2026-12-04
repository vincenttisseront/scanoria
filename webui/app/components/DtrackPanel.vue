<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Pilotage de Dependency-Track depuis la console (1.1), sans ouvrir son
interface : santé et diagnostic, mesures du portefeuille, projets créés par
Scanoria (un par projet analysé) avec leurs versions et leurs mesures, projets
orphelins, politiques, clé d'analyse et ses droits, dernier nettoyage. Tout est
automatique (synchronisation horaire) ; un administrateur peut synchroniser, ou
nettoyer après confirmation dans une modale (jamais automatique).
-->

<script setup lang="ts">
interface Metrics {
  critical?: number
  high?: number
  medium?: number
  low?: number
  unassigned?: number
  vulnerabilities?: number
  components?: number
  policyViolationsTotal?: number
  policyViolationsLicenseTotal?: number
  policyViolationsSecurityTotal?: number
  policyViolationsOperationalTotal?: number
  inheritedRiskScore?: number
  projects?: number
}
interface Version { uuid: string, version: string, active: boolean, last_bom_import: string | null, metrics: Metrics }
interface ProjectRow { key: string, tagged: boolean, project: { id: string, slug: string, name: string } | null, versions_total: number, versions: Version[], latest: Version | null }
interface Policy { name: string, operator: string | null, violation_state: string | null, conditions: number, subjects: string[], projects: number, global: boolean }
interface DtrackView {
  installed: boolean
  enabled: boolean
  healthy: boolean
  url: string | null
  stale: boolean
  health: { level: 'ok' | 'warning' | 'error', reasons: string[] }
  status: {
    at: string
    reachable: boolean
    dt_version?: string | null
    admin_known?: boolean
    scan_key?: { valid: boolean, permissions: string[] | null }
    portfolio?: Metrics | null
    scanoria_projects?: number
    other_projects?: number
    policies?: Policy[] | null
    last_cleanup?: { at: string, orphans: number, versions: number, failed: number, left: number, keep_versions: number } | null
    error?: { code: string, message: string } | null
  } | null
  projects: ProjectRow[]
  orphans: number
  missing_permissions: string[]
  pending: { id: string, action: 'sync' | 'cleanup' } | null
  last_request: { action: string, status: string, code: string | null, message: string | null, finished_at: string | null } | null
  keep_versions: number
}

const props = defineProps<{ isAdmin: boolean }>()

const { t, te } = useI18n()
const fmt = useFormat()
const { api } = useApi()
const req = useHelperRequest()

const URL = '/api/catalog/modules/dependency-track/dtrack'
const view = ref<DtrackView | null>(null)
const loading = ref(true)
const confirmOpen = ref(false)

async function load() {
  try {
    view.value = await api<DtrackView>(URL)
  }
  catch {
    view.value = null
  }
  finally {
    loading.value = false
  }
}
onMounted(load)

const busy = computed(() => req.running.value || !!view.value?.pending)
const pf = computed<Metrics>(() => view.value?.status?.portfolio ?? {})
const healthColor = computed(() => ({ ok: 'success', warning: 'warning', error: 'error' } as const)[view.value?.health.level ?? 'warning'])

function when(iso: string | null | undefined) {
  return iso ? fmt.date(iso) : '—'
}
function dtLink(uuid: string) {
  const base = view.value?.url
  return base ? `${base.replace(/\/+$/, '')}/projects/${uuid}` : null
}

async function act(action: 'sync' | 'cleanup') {
  confirmOpen.value = false
  await req.run(URL, { action }, { timeoutMs: 10 * 60_000 })
  await load()
}

const tiles = computed(() => [
  { key: 'projects', value: `${view.value?.status?.scanoria_projects ?? 0} / ${view.value?.status?.other_projects ?? 0}` },
  { key: 'components', value: String(pf.value.components ?? 0) },
  { key: 'vulnerabilities', value: String(pf.value.vulnerabilities ?? 0) },
  { key: 'violations', value: String(pf.value.policyViolationsTotal ?? 0) },
  { key: 'risk', value: String(pf.value.inheritedRiskScore ?? 0) },
])
const severities = ['critical', 'high', 'medium', 'low'] as const
const sevColor = { critical: 'error', high: 'warning', medium: 'info', low: 'neutral' } as const
</script>

<template>
  <UCard data-testid="dtrack-panel">
    <template #header>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2 class="font-semibold">
          {{ t('dtrackPanel.title') }}
        </h2>
        <div
          v-if="view"
          class="flex items-center gap-2 text-sm"
        >
          <UBadge
            :color="healthColor"
            variant="subtle"
            data-testid="dtrack-health"
            :label="t(`dtrackPanel.level.${view.health.level}`)"
          />
          <span
            v-if="view.status?.dt_version"
            class="text-muted"
          >{{ t('dtrackPanel.version', { v: view.status.dt_version }) }}</span>
        </div>
      </div>
    </template>

    <div
      v-if="loading"
      class="flex items-center gap-2 text-sm text-muted"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="animate-spin"
      />
      {{ t('dtrackPanel.loading') }}
    </div>
    <p
      v-else-if="!view"
      class="text-sm text-muted"
    >
      {{ t('dtrackPanel.unavailable') }}
    </p>
    <div
      v-else
      class="space-y-4 text-sm"
    >
      <p class="text-muted">
        {{ t('dtrackPanel.auto', { keep: view.keep_versions }) }}
      </p>

      <ul
        v-if="view.health.reasons.length"
        class="list-disc space-y-1 ps-5"
        data-testid="dtrack-reasons"
      >
        <li
          v-for="r in view.health.reasons"
          :key="r"
        >
          {{ t(`dtrackPanel.reason.${r}`, { perms: view.missing_permissions.join(', ') }) }}
        </li>
      </ul>
      <p
        v-if="view.status?.error"
        class="text-error"
        data-testid="dtrack-error"
      >
        {{ te(`dtrackPanel.err.${view.status.error.code}`) ? t(`dtrackPanel.err.${view.status.error.code}`) : view.status.error.code }}
      </p>

      <div
        v-if="view.status"
        class="grid grid-cols-2 gap-3 sm:grid-cols-5"
      >
        <div
          v-for="tile in tiles"
          :key="tile.key"
          class="rounded border border-default p-2"
          :data-testid="`dtrack-tile-${tile.key}`"
        >
          <div class="text-xs text-muted">
            {{ t(`dtrackPanel.tile.${tile.key}`) }}
          </div>
          <div class="text-lg font-semibold tabular-nums">
            {{ tile.value }}
          </div>
        </div>
      </div>
      <div
        v-if="view.status?.portfolio"
        class="flex flex-wrap gap-2"
      >
        <UBadge
          v-for="s in severities"
          :key="s"
          :color="sevColor[s]"
          variant="soft"
          :label="`${t(`dtrackPanel.sev.${s}`)} ${pf[s] ?? 0}`"
        />
        <UBadge
          color="neutral"
          variant="outline"
          :label="t('dtrackPanel.violationsSplit', { license: pf.policyViolationsLicenseTotal ?? 0, security: pf.policyViolationsSecurityTotal ?? 0, operational: pf.policyViolationsOperationalTotal ?? 0 })"
        />
      </div>

      <div v-if="view.status">
        <h3 class="mb-2 font-medium">
          {{ t('dtrackPanel.projects') }}
        </h3>
        <p
          v-if="!view.projects.length"
          class="text-muted"
        >
          {{ t('dtrackPanel.noProjects') }}
        </p>
        <div
          v-else
          class="overflow-x-auto"
        >
          <table
            class="w-full text-left"
            data-testid="dtrack-projects"
          >
            <thead class="text-xs text-muted">
              <tr>
                <th class="py-1 pe-3">
                  {{ t('dtrackPanel.col.project') }}
                </th>
                <th class="py-1 pe-3">
                  {{ t('dtrackPanel.col.version') }}
                </th>
                <th class="py-1 pe-3">
                  {{ t('dtrackPanel.col.imported') }}
                </th>
                <th class="py-1 pe-3">
                  {{ t('dtrackPanel.col.vulns') }}
                </th>
                <th class="py-1 pe-3">
                  {{ t('dtrackPanel.col.violations') }}
                </th>
                <th class="py-1" />
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="p in view.projects"
                :key="p.key"
                class="border-t border-default"
              >
                <td class="py-1 pe-3">
                  <NuxtLink
                    v-if="p.project"
                    :to="`/projects/${p.project.id}`"
                    class="text-primary"
                  >
                    {{ p.project.name }}
                  </NuxtLink>
                  <span
                    v-else
                    class="text-muted"
                    data-testid="dtrack-orphan"
                  >{{ t(p.tagged ? 'dtrackPanel.orphan' : 'dtrackPanel.untagged', { key: p.key }) }}</span>
                </td>
                <td class="py-1 pe-3">
                  {{ p.latest?.version ?? '—' }}
                  <span
                    v-if="p.versions_total > 1"
                    class="text-muted"
                  >{{ t('dtrackPanel.moreVersions', { n: p.versions_total - 1 }) }}</span>
                </td>
                <td class="py-1 pe-3">
                  {{ when(p.latest?.last_bom_import) }}
                </td>
                <td class="py-1 pe-3 tabular-nums">
                  {{ p.latest?.metrics.critical ?? 0 }} / {{ p.latest?.metrics.high ?? 0 }} / {{ p.latest?.metrics.medium ?? 0 }} / {{ p.latest?.metrics.low ?? 0 }}
                </td>
                <td class="py-1 pe-3 tabular-nums">
                  {{ p.latest?.metrics.policyViolationsTotal ?? 0 }}
                </td>
                <td class="py-1">
                  <UButton
                    v-if="p.latest && dtLink(p.latest.uuid)"
                    :to="dtLink(p.latest.uuid)!"
                    target="_blank"
                    rel="noopener noreferrer"
                    size="xs"
                    variant="ghost"
                    icon="i-lucide-external-link"
                    :aria-label="t('dtrackPanel.openProject')"
                  />
                </td>
              </tr>
            </tbody>
          </table>
          <p class="mt-1 text-xs text-muted">
            {{ t('dtrackPanel.vulnsLegend') }}
          </p>
        </div>
      </div>

      <div v-if="view.status?.policies">
        <h3 class="mb-2 font-medium">
          {{ t('dtrackPanel.policies') }}
        </h3>
        <p
          v-if="!view.status.policies.length"
          class="text-muted"
        >
          {{ t('dtrackPanel.noPolicies') }}
        </p>
        <ul
          v-else
          class="space-y-1"
          data-testid="dtrack-policies"
        >
          <li
            v-for="pol in view.status.policies"
            :key="pol.name"
          >
            <span class="font-medium">{{ pol.name }}</span>
            <span class="text-muted"> · {{ pol.violation_state ?? '—' }} · {{ t('dtrackPanel.conditions', { n: pol.conditions }) }} · {{ pol.global ? t('dtrackPanel.global') : t('dtrackPanel.scoped', { n: pol.projects }) }}</span>
          </li>
        </ul>
      </div>

      <dl class="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[max-content_1fr]">
        <dt class="text-muted">
          {{ t('dtrackPanel.syncedAt') }}
        </dt>
        <dd data-testid="dtrack-synced">
          {{ when(view.status?.at) }}
        </dd>
        <dt class="text-muted">
          {{ t('dtrackPanel.scanKey') }}
        </dt>
        <dd>
          {{ view.status?.scan_key?.valid ? t('dtrackPanel.keyValid') : t('dtrackPanel.keyInvalid') }}
        </dd>
        <dt class="text-muted">
          {{ t('dtrackPanel.lastCleanup') }}
        </dt>
        <dd data-testid="dtrack-cleanup">
          <template v-if="view.status?.last_cleanup">
            {{ t('dtrackPanel.cleanupDone', { at: when(view.status.last_cleanup.at), orphans: view.status.last_cleanup.orphans, versions: view.status.last_cleanup.versions }) }}
          </template>
          <template v-else>
            —
          </template>
        </dd>
      </dl>

      <div
        v-if="props.isAdmin"
        class="flex flex-wrap items-center gap-2"
      >
        <UButton
          data-testid="dtrack-sync"
          icon="i-lucide-refresh-cw"
          variant="soft"
          :loading="req.running.value"
          :disabled="busy || !view.healthy || !view.enabled"
          :label="t('dtrackPanel.sync')"
          @click="act('sync')"
        />
        <UButton
          data-testid="dtrack-cleanup-button"
          icon="i-lucide-trash-2"
          color="warning"
          variant="outline"
          :disabled="busy || !view.healthy || !view.enabled"
          :label="t('dtrackPanel.cleanup', { n: view.orphans })"
          @click="confirmOpen = true"
        />
      </div>
      <RequestProgress
        :active="busy"
        :label="req.label.value || t('dtrackPanel.running')"
      />
    </div>

    <ConfirmModal
      v-model:open="confirmOpen"
      :title="t('dtrackPanel.confirmTitle')"
      :body="t('dtrackPanel.confirmBody', { keep: view?.keep_versions ?? 20, n: view?.orphans ?? 0 })"
      :confirm-label="t('dtrackPanel.confirm')"
      color="warning"
      :loading="req.running.value"
      @confirm="act('cleanup')"
    />
  </UCard>
</template>
