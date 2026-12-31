<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Assistant d'ajout d'un projet (F1) : dépôt d'une forge connue (avec aperçu
de la détection), URL Git libre (jeton HTTPS, ou clé SSH et clés d'hôte
relevées puis confirmées), ou archive téléversée. Profil, gate et
planification sont choisis automatiquement et modifiables ensuite.
1.1 : trois étapes visibles (source, connexion et détection, ajout), test de
connexion d'un dépôt HTTPS (branches lues, branche par défaut proposée) et
première analyse lancée dès l'ajout (case cochée par défaut).
-->

<script setup lang="ts">
import type { Forge, ForgeRepo, Project, ProjectDetection } from '~/composables/useProjects'

definePageMeta({ role: 'operator' })
const { t } = useI18n()
useHead({ title: computed(() => t('projects.new.title')) })
const session = useSession()
const { api, message } = useProjects()
const { errorToast } = useApi()
const toast = useToast()

type Mode = 'forge' | 'git' | 'archive'
const mode = ref<Mode>('forge')
const modes = computed(() => [
  { label: t('projects.new.fromForge'), value: 'forge' },
  { label: t('projects.new.fromUrl'), value: 'git' },
  { label: t('projects.new.fromArchive'), value: 'archive' },
])
const error = ref('')
const errorObj = ref<unknown>(null)
function setMode(m: Mode) {
  mode.value = m
  error.value = ''
  errorObj.value = null
}
const saving = ref(false)
// Première analyse dès l'ajout (défaut sûr : lecture seule, profil du projet).
const firstScan = ref(true)

async function created(body: Record<string, unknown>) {
  saving.value = true
  error.value = ''
  errorObj.value = null
  try {
    const res = await api<{ project: Project }>('/api/projects', { method: 'POST', body })
    const p = res.project
    if (firstScan.value) {
      try {
        const ref = p.source_kind === 'archive' ? 'archive' : p.default_branch ?? p.tracked_branches?.[0] ?? 'main'
        const scan = await api<{ scan_id: string, number: number }>(`/api/projects/${p.id}/scans`, { method: 'POST', body: { ref } })
        toast.add({ title: t('projects.new.firstScanQueued', { number: scan.number }), color: 'success' })
        await navigateTo(`/scans/${scan.scan_id}`)
        return
      }
      catch (err) {
        // Projet ajouté ; seule la première analyse n'a pas pu être déposée.
        toast.add(errorToast(err, t('projects.new.firstScanFailed')))
      }
    }
    await navigateTo(`/projects/${p.id}`)
  }
  catch (err) {
    error.value = message(err)
    errorObj.value = err
  }
  finally {
    saving.value = false
  }
}

// --- Depuis une forge ---
const forges = ref<Forge[]>([])
const forgeId = ref<string | undefined>(undefined)
const repos = ref<ForgeRepo[] | null>(null)
const reposLoading = ref(false)
const repoFilter = ref('')
const selected = ref<ForgeRepo | null>(null)
const preview = ref<{ detection: ProjectDetection, branches: string[] } | null>(null)
const previewing = ref(false)

onMounted(async () => {
  try {
    forges.value = (await api<{ items: Forge[] }>('/api/forges')).items
    if (forges.value.length) forgeId.value = forges.value[0]!.id
    else mode.value = 'git'
  }
  catch (err) {
    error.value = message(err)
    errorObj.value = err
  }
})
watch(forgeId, async (id) => {
  repos.value = null
  selected.value = null
  preview.value = null
  if (!id) return
  reposLoading.value = true
  try {
    repos.value = (await api<{ items: ForgeRepo[] }>(`/api/forges/${id}/repos`)).items
  }
  catch (err) {
    error.value = message(err)
    errorObj.value = err
  }
  finally {
    reposLoading.value = false
  }
})
const forgeItems = computed(() => forges.value.map(f => ({ label: f.name, value: f.id })))
const shownRepos = computed(() => {
  const q = repoFilter.value.trim().toLowerCase()
  return (repos.value ?? []).filter(r => !q || r.full_name.toLowerCase().includes(q)).slice(0, 200)
})

async function pick(r: ForgeRepo) {
  selected.value = r
  preview.value = null
  previewing.value = true
  error.value = ''
  try {
    preview.value = await api('/api/projects/preview', { method: 'POST', body: { forge_id: forgeId.value!, repo: r.full_name } })
  }
  catch (err) {
    error.value = message(err)
    errorObj.value = err
  }
  finally {
    previewing.value = false
  }
}

/** Après une installation : aperçu relu en place (la boîte de dialogue reste ouverte sur son bilan). */
const reloading = ref(false)
async function reloadPreview() {
  const repo = selected.value
  if (!repo) return
  reloading.value = true
  try {
    const fresh = await api<NonNullable<typeof preview.value>>('/api/projects/preview', { method: 'POST', body: { forge_id: forgeId.value!, repo: repo.full_name } })
    if (selected.value === repo && preview.value) preview.value = fresh
  }
  catch (err) {
    error.value = message(err)
    errorObj.value = err
  }
  finally {
    reloading.value = false
  }
}

// --- URL Git libre ---
const git = reactive({ url: '', auth: 'none' as 'none' | 'token' | 'ssh-key', token: '', username: '', privateKey: '', branch: '' })
const isSsh = computed(() => /^(ssh:\/\/|[A-Za-z0-9._-]+@[^:/]+:)/.test(git.url.trim()))
const authItems = computed(() => [
  { label: t('projects.new.authNone'), value: 'none' },
  { label: t('projects.new.authToken'), value: 'token' },
  { label: t('projects.new.authSsh'), value: 'ssh-key' },
])
watch(isSsh, (ssh) => {
  if (ssh) git.auth = 'ssh-key'
  else if (git.auth === 'ssh-key') git.auth = 'none'
})
const hostKeys = ref<{ host: string, keys: { type: string, fingerprint: string }[], known_hosts: string } | null>(null)
const scanning = ref(false)
const keysConfirmed = ref(false)
async function scanKeys() {
  scanning.value = true
  hostKeys.value = null
  keysConfirmed.value = false
  error.value = ''
  try {
    hostKeys.value = await api('/api/projects/ssh-hostkeys', { method: 'POST', body: { url: git.url.trim() } })
  }
  catch (err) {
    error.value = message(err)
    errorObj.value = err
  }
  finally {
    scanning.value = false
  }
}
// Test de connexion (HTTPS) : une requête de lecture des références, rien n'est
// cloné ; les branches trouvées sont proposées. En SSH, le relevé des clés
// d'hôte tient lieu de test.
const conn = reactive({ state: 'idle' as 'idle' | 'testing' | 'ok' | 'failed', branches: [] as string[], defaultBranch: null as string | null, error: null as unknown, message: '' })
watch(() => [git.url, git.auth, git.token, git.username], () => {
  Object.assign(conn, { state: 'idle', branches: [], defaultBranch: null, error: null, message: '' })
})
async function testConnection() {
  conn.state = 'testing'
  try {
    const res = await api<{ default_branch: string | null, branches: string[] }>('/api/projects/test-connection', {
      method: 'POST',
      body: {
        url: git.url.trim(),
        ...(git.auth === 'token' && git.token ? { token: git.token } : {}),
        ...(git.auth === 'token' && git.username ? { username: git.username } : {}),
      },
    })
    Object.assign(conn, { state: 'ok', branches: res.branches, defaultBranch: res.default_branch, error: null, message: '' })
    if (!git.branch && res.default_branch) git.branch = res.default_branch
  }
  catch (err) {
    Object.assign(conn, { state: 'failed', branches: [], defaultBranch: null, error: err, message: message(err) })
  }
}
const otherBranches = computed(() => conn.branches.filter(b => b !== git.branch.trim()).slice(0, 10))

// Étapes de l'assistant (affichage) : 1 source, 2 connexion et détection, 3 ajout.
const step = computed(() => {
  if (mode.value === 'forge') return selected.value ? (preview.value ? 3 : 2) : 1
  if (mode.value === 'archive') return archiveFile.value ? (archiveName.value.trim() ? 3 : 2) : 1
  if (!git.url.trim()) return 1
  const tested = isSsh.value ? !!hostKeys.value && keysConfirmed.value : conn.state === 'ok'
  return tested ? 3 : 2
})
const steps = computed(() => [
  { n: 1, title: t('projects.wizard.source'), help: t('projects.wizard.sourceHelp') },
  { n: 2, title: t('projects.wizard.connection'), help: t('projects.wizard.connectionHelp') },
  { n: 3, title: t('projects.wizard.add'), help: t('projects.wizard.addHelp') },
])

const canAddGit = computed(() => {
  if (!git.url.trim()) return false
  if (git.auth === 'token') return !!git.token
  if (git.auth === 'ssh-key') return !!git.privateKey && !!hostKeys.value && keysConfirmed.value
  return true
})
function addGit() {
  const auth = git.auth === 'token'
    ? { kind: 'token', token: git.token, ...(git.username ? { username: git.username } : {}) }
    : git.auth === 'ssh-key'
      ? { kind: 'ssh-key', private_key: git.privateKey.replace(/\r\n/g, '\n').trimEnd() + '\n', known_hosts: hostKeys.value!.known_hosts }
      : { kind: 'none' }
  return created({ source: 'git', url: git.url.trim(), auth, ...(git.branch ? { default_branch: git.branch.trim() } : {}) })
}

// --- Archive ---
const archiveName = ref('')
const archiveFile = ref<File | null>(null)
const uploading = ref(false)
function onFile(e: Event) {
  const f = (e.target as HTMLInputElement).files?.[0] ?? null
  archiveFile.value = f
  if (f && !archiveName.value) archiveName.value = f.name.replace(/\.(zip|tar|tar\.gz|tgz)$/i, '')
}
async function addArchive() {
  if (!archiveFile.value) return
  uploading.value = true
  error.value = ''
  try {
    const up = await api<{ upload_id: string }>('/api/projects/uploads', {
      method: 'PUT', body: archiveFile.value, headers: { 'content-type': 'application/octet-stream' },
    })
    uploading.value = false
    await created({ source: 'archive', upload_id: up.upload_id, name: archiveName.value.trim() })
  }
  catch (err) {
    error.value = message(err)
    errorObj.value = err
  }
  finally {
    uploading.value = false
  }
}
</script>

<template>
  <PageShell :title="t('projects.new.title')">
    <template #actions>
      <UButton
        to="/projects"
        icon="i-lucide-arrow-left"
        color="neutral"
        variant="ghost"
        :label="t('projects.title')"
      />
    </template>

    <p class="text-sm text-muted">
      {{ t('projects.new.help') }}
    </p>

    <ol
      class="grid gap-2 sm:grid-cols-3"
      data-testid="wizard-steps"
    >
      <li
        v-for="st in steps"
        :key="st.n"
        class="flex items-start gap-2 rounded-md border p-2"
        :class="st.n === step ? 'border-primary bg-primary/5' : 'border-default'"
        :aria-current="st.n === step ? 'step' : undefined"
      >
        <span
          class="flex size-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold"
          :class="st.n < step ? 'bg-success text-inverted' : st.n === step ? 'bg-primary text-inverted' : 'bg-elevated text-muted'"
        >
          <UIcon
            v-if="st.n < step"
            name="i-lucide-check"
            class="size-3.5"
          />
          <template v-else>{{ st.n }}</template>
        </span>
        <span>
          <span class="block text-sm font-medium">{{ st.title }}</span>
          <span class="block text-xs text-muted">{{ st.help }}</span>
        </span>
      </li>
    </ol>

    <div
      class="flex flex-wrap gap-2"
      role="tablist"
    >
      <UButton
        v-for="m in modes"
        :key="m.value"
        role="tab"
        :aria-selected="mode === m.value"
        :color="mode === m.value ? 'primary' : 'neutral'"
        :variant="mode === m.value ? 'solid' : 'subtle'"
        :label="m.label"
        @click="setMode(m.value as Mode)"
      />
    </div>

    <ErrorAlert
      v-if="error"
      :error="errorObj"
      :title="error"
    />

    <!-- Depuis une forge -->
    <template v-if="mode === 'forge'">
      <UCard v-if="!forges.length">
        <p class="text-sm text-muted">
          {{ t('projects.new.noForge') }}
        </p>
        <UButton
          v-if="session.can('admin')"
          to="/projects/forges"
          class="mt-3"
          icon="i-lucide-plug"
          :label="t('projects.forges.addTitle')"
        />
      </UCard>
      <UCard v-else>
        <div class="flex flex-wrap items-end gap-3">
          <UFormField :label="t('projects.new.forge')">
            <USelect
              v-model="forgeId"
              :items="forgeItems"
              class="w-64"
            />
          </UFormField>
          <UInput
            v-model="repoFilter"
            icon="i-lucide-search"
            :placeholder="t('projects.filter')"
            class="w-72"
          />
        </div>
        <div
          v-if="reposLoading"
          class="mt-3 flex items-center gap-2 text-sm text-muted"
          role="status"
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="size-4 animate-spin"
          />
          {{ t('projects.new.loadingRepos') }}
        </div>
        <ul
          v-else-if="repos"
          class="mt-3 max-h-80 divide-y divide-default overflow-y-auto text-sm"
        >
          <li
            v-for="r in shownRepos"
            :key="r.full_name"
            class="flex items-center justify-between gap-2 py-1.5"
          >
            <span>
              <span class="font-mono">{{ r.full_name }}</span>
              <span
                v-if="r.private"
                class="ml-2 text-xs text-muted"
              >{{ t('projects.new.private') }}</span>
            </span>
            <NuxtLink
              v-if="r.project_id"
              :to="`/projects/${r.project_id}`"
              class="text-xs text-primary hover:underline"
            >{{ t('projects.new.alreadyProject') }}</NuxtLink>
            <UButton
              v-else
              size="xs"
              color="neutral"
              variant="subtle"
              :disabled="r.empty || r.archived"
              :loading="previewing && selected?.full_name === r.full_name"
              :label="t('projects.new.choose')"
              @click="pick(r)"
            />
          </li>
          <li
            v-if="!shownRepos.length"
            class="py-2 text-muted"
          >
            {{ t('projects.new.noRepo') }}
          </li>
        </ul>
      </UCard>

      <UCard v-if="selected && (preview || previewing)">
        <template #header>
          <h2 class="font-semibold">
            {{ t('projects.new.previewTitle', { repo: selected.full_name }) }}
          </h2>
          <p class="text-sm text-muted">
            {{ t('projects.new.previewHelp') }}
          </p>
        </template>
        <div
          v-if="previewing"
          class="flex items-center gap-2 text-sm text-muted"
          role="status"
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="size-4 animate-spin"
          />
          {{ t('projects.new.detecting') }}
        </div>
        <ProjectDetection
          v-else
          :detection="preview!.detection"
          :can-install="session.can('admin')"
          :refreshing="reloading"
          @installed="reloadPreview"
        />
        <template #footer>
          <div class="flex flex-wrap items-center justify-end gap-4">
            <UCheckbox
              v-model="firstScan"
              :label="t('projects.new.firstScan')"
              data-testid="first-scan"
            />
            <UButton
              icon="i-lucide-plus"
              :loading="saving"
              :disabled="previewing"
              :label="t('projects.new.addButton')"
              @click="created({ source: 'forge', forge_id: forgeId, repo: selected.full_name })"
            />
          </div>
        </template>
      </UCard>
    </template>

    <!-- URL Git libre -->
    <UCard v-else-if="mode === 'git'">
      <form
        class="space-y-4"
        @submit.prevent="addGit"
      >
        <UFormField
          :label="t('projects.new.url')"
          :help="t('projects.new.urlHelp')"
        >
          <UInput
            v-model="git.url"
            class="w-full"
            placeholder="https://git.exemple.test/equipe/depot.git"
          />
        </UFormField>
        <UFormField :label="t('projects.new.auth')">
          <USelect
            v-model="git.auth"
            :items="isSsh ? authItems.filter(a => a.value === 'ssh-key') : authItems.filter(a => a.value !== 'ssh-key')"
            class="w-64"
          />
        </UFormField>
        <template v-if="git.auth === 'token'">
          <UFormField :label="t('projects.new.token')">
            <UInput
              v-model="git.token"
              type="password"
              autocomplete="off"
              class="w-full"
            />
          </UFormField>
          <UFormField
            :label="t('projects.new.username')"
            :help="t('projects.new.usernameHelp')"
          >
            <UInput
              v-model="git.username"
              autocomplete="off"
              class="w-64"
            />
          </UFormField>
        </template>
        <template v-if="git.auth === 'ssh-key'">
          <UFormField
            :label="t('projects.new.privateKey')"
            :help="t('projects.new.privateKeyHelp')"
          >
            <UTextarea
              v-model="git.privateKey"
              :rows="5"
              autocomplete="off"
              class="w-full font-mono"
            />
          </UFormField>
          <div class="space-y-2">
            <UButton
              icon="i-lucide-fingerprint"
              color="neutral"
              variant="subtle"
              :loading="scanning"
              :disabled="!git.url"
              :label="t('projects.new.scanKeys')"
              @click="scanKeys"
            />
            <div
              v-if="hostKeys"
              class="space-y-2 rounded border border-default p-3 text-sm"
            >
              <p>{{ t('projects.new.keysFor', { host: hostKeys.host }) }}</p>
              <ul class="font-mono text-xs">
                <li
                  v-for="k in hostKeys.keys"
                  :key="k.fingerprint"
                >
                  {{ k.type }} {{ k.fingerprint }}
                </li>
              </ul>
              <UCheckbox
                v-model="keysConfirmed"
                :label="t('projects.new.keysConfirm')"
              />
            </div>
          </div>
        </template>
        <div
          v-if="!isSsh"
          class="space-y-2"
          data-testid="connection-test"
        >
          <UButton
            icon="i-lucide-plug-zap"
            color="neutral"
            variant="subtle"
            :loading="conn.state === 'testing'"
            :disabled="!git.url.trim() || (git.auth === 'token' && !git.token)"
            :label="t('projects.wizard.test')"
            @click="testConnection"
          />
          <UAlert
            v-if="conn.state === 'ok'"
            color="success"
            variant="subtle"
            icon="i-lucide-circle-check"
            :title="t('projects.wizard.testOk', { count: conn.branches.length })"
            :description="conn.defaultBranch ? t('projects.wizard.defaultBranch', { branch: conn.defaultBranch }) : undefined"
          />
          <ErrorAlert
            v-else-if="conn.state === 'failed'"
            :error="conn.error"
            :title="conn.message"
          />
        </div>
        <UFormField
          :label="t('projects.new.branch')"
          :help="t('projects.new.branchHelp')"
        >
          <UInput
            v-model="git.branch"
            class="w-64"
            placeholder="main"
          />
          <div
            v-if="otherBranches.length"
            class="mt-2 flex flex-wrap gap-1"
          >
            <UButton
              v-for="b in otherBranches"
              :key="b"
              size="xs"
              color="neutral"
              variant="outline"
              :label="b"
              @click="git.branch = b"
            />
          </div>
        </UFormField>
        <div class="flex flex-wrap items-center justify-end gap-4">
          <UCheckbox
            v-model="firstScan"
            :label="t('projects.new.firstScan')"
            data-testid="first-scan"
          />
          <UButton
            type="submit"
            icon="i-lucide-plus"
            :loading="saving"
            :disabled="!canAddGit"
            :label="t('projects.new.addButton')"
          />
        </div>
      </form>
    </UCard>

    <!-- Archive -->
    <UCard v-else>
      <form
        class="space-y-4"
        @submit.prevent="addArchive"
      >
        <div class="space-y-1">
          <label
            for="project-archive-file"
            class="block text-sm font-medium"
          >{{ t('projects.new.archiveFile') }}</label>
          <input
            id="project-archive-file"
            type="file"
            accept=".zip,.tar,.tar.gz,.tgz,application/zip,application/x-tar,application/gzip"
            class="text-sm"
            aria-describedby="project-archive-help"
            @change="onFile"
          >
          <p
            id="project-archive-help"
            class="text-sm text-muted"
          >
            {{ t('projects.new.archiveHelp') }}
          </p>
        </div>
        <UFormField :label="t('projects.name')">
          <UInput
            v-model="archiveName"
            class="w-full"
            maxlength="200"
          />
        </UFormField>
        <div class="flex flex-wrap items-center justify-end gap-4">
          <UCheckbox
            v-model="firstScan"
            :label="t('projects.new.firstScan')"
            data-testid="first-scan"
          />
          <UButton
            type="submit"
            icon="i-lucide-upload"
            :loading="uploading || saving"
            :disabled="!archiveFile || !archiveName.trim()"
            :label="uploading ? t('projects.new.uploading') : t('projects.new.addButton')"
          />
        </div>
      </form>
    </UCard>
  </PageShell>
</template>
