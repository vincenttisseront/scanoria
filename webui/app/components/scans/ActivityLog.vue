<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Fenêtre « Activité en direct » d'une analyse (1.1.8), façon terminal : tout
ce que font la console et le runner, dans l'ordre et horodaté (mise en file,
prise par le runner, récupération du dépôt, détection, attente de place,
préparation et commande de chaque module, sorties des outils, fin, durée,
code de sortie, raison d'un échec ou d'un module ignoré, relances). Relu
toutes les secondes pendant l'analyse, par curseur (rien n'est relu deux
fois) ; ensuite, journal gardé par le worker. Filtres par module et par
niveau, recherche, suivi automatique, pause, copie et téléchargement.
Indicateur permanent « en attente de : … depuis … ». Secrets déjà masqués
côté serveur ; tout est affiché comme texte.
-->

<script setup lang="ts">
import type { ActivityLine, ActivityText } from '~/utils/activity'
import { consoleLines, formatLine, isOutput, mergeLines, moduleReasons, toPlainText, waitingFor } from '~/utils/activity'

const props = defineProps<{ scan: ScanDetail, now: number }>()
const emit = defineEmits<{ reasons: [Map<string, string>] }>()
const { t, te } = useI18n()
const { api } = useApi()
const { scanError } = useScanText()
const fmt = useFormat()
const toast = useToast()
const session = useSession()
const canSeeOutput = computed(() => session.can('operator'))

const MAX_LINES = 20_000
const POLL_MS = 1000
const runner = ref<ActivityLine[]>([])
const attempts = ref<number[]>([])
const loaded = ref(false)
const error = ref('')
const active = computed(() => ACTIVE_STATUSES.includes(props.scan.status))
const text: ActivityText = {
  t: (k, p) => t(k, p ?? {}),
  te: k => te(k),
  duration: ms => formatDuration(ms),
  time: iso => fmt.time(iso),
}

// --- Lecture par curseur ---
const cursor = { attempt: null as number | null, offset: 0 }
let timer: ReturnType<typeof setTimeout> | undefined
let stopped = false
let inflight = false
const seen = new Set<string>()

interface ActivityResponse {
  attempts: number[]
  attempt: number | null
  events: { seq: number, ts: string, lvl: ActivityLine['lvl'], ev: string, mod?: string, text?: string, data?: Record<string, unknown>, attempt: number }[]
  next: number
  eof: boolean
  live: boolean
}

async function pull(): Promise<void> {
  if (inflight) return
  inflight = true
  try {
    // Plusieurs morceaux d'affilée tant que le serveur en a (ouverture d'une longue analyse).
    for (let i = 0; i < 40; i++) {
      const q = new URLSearchParams({ offset: String(cursor.offset) })
      if (cursor.attempt !== null) q.set('attempt', String(cursor.attempt))
      const res = await api<ActivityResponse>(`/api/scans/${encodeURIComponent(props.scan.id)}/activity?${q}`)
      attempts.value = res.attempts
      if (cursor.attempt === null && res.attempt !== null) cursor.attempt = res.attempt
      const fresh: ActivityLine[] = []
      for (const e of res.events) {
        const key = `${e.attempt}:${e.seq}`
        if (seen.has(key)) continue
        seen.add(key)
        fresh.push({ key, ts: e.ts, lvl: e.lvl, ev: e.ev, mod: e.mod, text: e.text, data: e.data, attempt: e.attempt })
      }
      if (fresh.length) {
        const next = runner.value.concat(fresh)
        runner.value = next.length > MAX_LINES ? next.slice(next.length - MAX_LINES) : next
      }
      cursor.offset = res.next
      if (!res.eof) continue
      // Tentative suivante (relance G12) : reprise à son début.
      const later = res.attempts.find(a => cursor.attempt !== null && a > cursor.attempt)
      if (later === undefined) break
      cursor.attempt = later
      cursor.offset = 0
    }
    error.value = ''
  }
  catch (err) {
    error.value = scanError(err)
  }
  finally {
    inflight = false
    loaded.value = true
  }
}

// Relecture chaque seconde pendant l'analyse seulement ; recul après une erreur.
function schedule() {
  clearTimeout(timer)
  if (stopped || !active.value) return
  timer = setTimeout(async () => {
    if (!document.hidden) await pull()
    schedule()
  }, error.value ? POLL_MS * 5 : POLL_MS)
}
onMounted(async () => {
  await pull()
  schedule()
})
onBeforeUnmount(() => {
  stopped = true
  clearTimeout(timer)
})
// Fin de l'analyse : une dernière lecture (copie gardée par le worker).
watch(active, (now, before) => {
  if (before && !now) void pull()
  if (now && !before) schedule()
})

// --- Lignes affichées ---
const all = computed(() => mergeLines(runner.value, consoleLines(props.scan, runner.value)))
watch(all, lines => emit('reasons', moduleReasons(text, lines)), { immediate: true })

const moduleFilter = ref('all')
const levelFilter = ref<'all' | 'steps' | 'problems'>('all')
const search = ref('')
const follow = ref(true)
const paused = ref(false)
const frozen = ref<ActivityLine[] | null>(null)
watch(paused, (p) => {
  frozen.value = p ? all.value : null
})

const moduleItems = computed(() => {
  const ids = new Set<string>()
  for (const m of props.scan.plan?.modules ?? []) ids.add(m.id)
  for (const l of runner.value) if (l.mod) ids.add(l.mod)
  return [
    { label: t('scans.activity.filters.allModules'), value: 'all' },
    { label: t('scans.activity.filters.analysis'), value: '_analysis' },
    ...[...ids].sort((a, b) => a.localeCompare(b)).map(id => ({ label: id, value: id })),
  ]
})
const levelItems = computed(() => [
  { label: t('scans.activity.filters.allLevels'), value: 'all' },
  { label: t('scans.activity.filters.steps'), value: 'steps' },
  { label: t('scans.activity.filters.problems'), value: 'problems' },
])

const shown = computed(() => {
  const base = frozen.value ?? all.value
  const q = search.value.trim().toLowerCase()
  return base.filter((l) => {
    if (moduleFilter.value === '_analysis' && l.mod) return false
    if (moduleFilter.value !== 'all' && moduleFilter.value !== '_analysis' && l.mod !== moduleFilter.value) return false
    if (levelFilter.value === 'steps' && isOutput(l)) return false
    if (levelFilter.value === 'problems' && l.lvl !== 'warn' && l.lvl !== 'error') return false
    if (q && !`${l.mod ?? ''} ${formatLine(text, l)}`.toLowerCase().includes(q)) return false
    return true
  })
})
const VISIBLE = 3000
const visible = computed(() => shown.value.slice(-VISIBLE))
const hidden = computed(() => shown.value.length - visible.value.length)

// --- Suivi automatique ---
const box = ref<HTMLElement | null>(null)
function onScroll() {
  const el = box.value
  if (!el) return
  const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 24
  if (!atBottom && follow.value) follow.value = false
}
watch(() => visible.value.length, async () => {
  if (!follow.value) return
  await nextTick()
  if (box.value) box.value.scrollTop = box.value.scrollHeight
})
function resumeFollow() {
  follow.value = true
  paused.value = false
  void nextTick(() => {
    if (box.value) box.value.scrollTop = box.value.scrollHeight
  })
}

// --- En attente de ---
const waiting = computed(() => waitingFor(text, props.scan, runner.value, props.now))
const waitingSince = computed(() => {
  const s = waiting.value?.since ? Date.parse(waiting.value.since) : Number.NaN
  return Number.isFinite(s) ? formatDuration(Math.max(0, props.now - s)) : null
})

// --- Copie et téléchargement ---
async function copy() {
  try {
    await navigator.clipboard.writeText(toPlainText(text, shown.value))
    toast.add({ title: t('scans.activity.copied'), color: 'success' })
  }
  catch {
    toast.add({ title: t('scans.activity.copyFailed'), color: 'error' })
  }
}
function download() {
  const blob = new Blob([toPlainText(text, all.value)], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `scanoria-analyse-${props.scan.number}-activite.log`
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

const levelClass = (l: ActivityLine) => {
  if (l.lvl === 'error') return 'text-red-400'
  if (l.lvl === 'warn') return 'text-amber-300'
  if (isOutput(l)) return 'text-neutral-300'
  return 'text-neutral-100'
}
const PALETTE = ['text-sky-300', 'text-emerald-300', 'text-violet-300', 'text-pink-300', 'text-teal-300', 'text-orange-300', 'text-lime-300', 'text-cyan-300']
function modClass(mod: string | undefined) {
  if (!mod) return 'text-neutral-400'
  let h = 0
  for (const c of mod) h = (h * 31 + c.charCodeAt(0)) >>> 0
  return PALETTE[h % PALETTE.length]
}
const who = (l: ActivityLine) => l.mod ?? (l.console ? 'console' : l.ev.startsWith('source.') ? 'source' : 'runner')
const clock = (iso: string) => {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return `${fmt.time(iso)}.${String(d.getMilliseconds()).padStart(3, '0')}`
}
</script>

<template>
  <UCard data-testid="activity-log">
    <template #header>
      <div class="flex flex-wrap items-center gap-2">
        <h2 class="flex items-center gap-2 font-semibold">
          <UIcon
            name="i-lucide-terminal"
            class="size-4"
          />
          {{ active ? t('scans.activity.titleLive') : t('scans.activity.title') }}
        </h2>
        <UBadge
          v-if="active"
          color="success"
          variant="subtle"
          :label="paused ? t('scans.activity.pausedBadge') : t('scans.activity.liveBadge')"
          :icon="paused ? 'i-lucide-pause' : 'i-lucide-radio'"
        />
        <span
          v-if="attempts.length > 1"
          class="text-sm text-muted"
        >{{ t('scans.activity.attempts', { count: attempts.length }) }}</span>
        <span class="ml-auto flex flex-wrap items-center gap-1">
          <UButton
            v-if="active"
            size="xs"
            color="neutral"
            variant="ghost"
            :icon="paused ? 'i-lucide-play' : 'i-lucide-pause'"
            :label="paused ? t('scans.activity.resume') : t('scans.activity.pause')"
            data-testid="activity-pause"
            @click="paused = !paused"
          />
          <UButton
            size="xs"
            color="neutral"
            variant="ghost"
            icon="i-lucide-copy"
            :label="t('scans.activity.copy')"
            :disabled="!shown.length"
            data-testid="activity-copy"
            @click="copy"
          />
          <UButton
            size="xs"
            color="neutral"
            variant="ghost"
            icon="i-lucide-download"
            :label="t('scans.activity.download')"
            :disabled="!all.length"
            data-testid="activity-download"
            @click="download"
          />
        </span>
      </div>
      <p class="mt-1 text-sm text-muted">
        {{ canSeeOutput ? t('scans.activity.help') : t('scans.activity.helpViewer') }}
      </p>
    </template>

    <!-- Jamais d'analyse active sans explication de ce qu'elle attend. -->
    <div
      v-if="waiting"
      class="mb-3 flex items-start gap-2 rounded-md border border-default bg-elevated px-3 py-2 text-sm"
      data-testid="activity-waiting"
      role="status"
      aria-live="polite"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="mt-0.5 size-4 shrink-0 animate-spin text-primary"
      />
      <span>
        <span class="font-medium">{{ t('scans.activity.waitingFor') }}</span>
        {{ waiting.what }}<template v-if="waitingSince">
          · {{ t('scans.activity.since', { time: waitingSince }) }}
        </template>
      </span>
    </div>

    <div class="mb-2 flex flex-wrap items-center gap-2">
      <USelect
        v-model="moduleFilter"
        :items="moduleItems"
        size="sm"
        class="w-full sm:w-48"
        :aria-label="t('scans.activity.filters.module')"
      />
      <USelect
        v-model="levelFilter"
        :items="levelItems"
        size="sm"
        class="w-full sm:w-48"
        :aria-label="t('scans.activity.filters.level')"
      />
      <UInput
        v-model="search"
        size="sm"
        icon="i-lucide-search"
        :placeholder="t('scans.activity.search')"
        class="w-full sm:w-64"
        data-testid="activity-search"
      />
      <UCheckbox
        v-model="follow"
        :label="t('scans.activity.follow')"
        class="ml-auto"
        @update:model-value="(v: boolean | 'indeterminate') => { if (v === true) resumeFollow() }"
      />
    </div>

    <ErrorAlert
      v-if="error"
      class="mb-2"
      :title="error"
    />
    <div
      ref="box"
      class="h-[28rem] overflow-auto rounded-md bg-neutral-950 p-3 font-mono text-xs leading-5 text-neutral-100"
      data-testid="activity-box"
      :aria-label="t('scans.activity.title')"
      @scroll="onScroll"
    >
      <p
        v-if="!loaded"
        class="flex items-center gap-2 text-neutral-400"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="animate-spin"
        />
        {{ t('app.loading') }}
      </p>
      <p
        v-else-if="!runner.length"
        class="text-neutral-400"
        data-testid="activity-empty"
      >
        {{ active ? t('scans.activity.emptyLive') : t('scans.activity.empty') }}
      </p>
      <p
        v-if="loaded && all.length && !shown.length"
        class="text-neutral-400"
      >
        {{ t('scans.activity.noMatch') }}
      </p>
      <p
        v-if="hidden > 0"
        class="text-neutral-500"
      >
        {{ t('scans.activity.hidden', { count: hidden }) }}
      </p>
      <div
        v-for="l in visible"
        :key="l.key"
        class="mb-1 whitespace-pre-wrap break-words sm:mb-0 sm:flex sm:gap-2"
        :data-ev="l.ev"
      >
        <!-- Sur téléphone, l'heure et le module au-dessus du message. -->
        <span class="flex shrink-0 gap-2">
          <span class="shrink-0 text-neutral-500 tabular-nums">{{ clock(l.ts) }}</span>
          <span
            class="shrink-0 truncate sm:w-28"
            :class="modClass(l.mod)"
            :title="who(l)"
          >{{ who(l) }}</span>
        </span>
        <span
          class="block min-w-0 [overflow-wrap:anywhere]"
          :class="levelClass(l)"
        ><template v-if="l.ev === 'module.run'">$ </template>{{ formatLine(text, l) }}</span>
      </div>
    </div>
    <div
      v-if="active && !follow"
      class="mt-2 flex justify-end"
    >
      <UButton
        size="xs"
        color="primary"
        variant="soft"
        icon="i-lucide-arrow-down-to-line"
        :label="t('scans.activity.jumpLatest')"
        @click="resumeFollow"
      />
    </div>
  </UCard>
</template>
