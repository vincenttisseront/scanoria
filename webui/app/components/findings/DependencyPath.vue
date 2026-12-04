<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Chemin d'introduction d'un composant vulnérable, dans la fiche d'un résultat
de dépendance : graphe en couches, de l'application à gauche jusqu'au
composant visé à droite, lu dans le graphe du dernier SBOM
(GET /api/findings/:id/paths). Le chemin le plus court est mis en avant ;
survoler un composant ou choisir un chemin dans la liste éclaire les chemins
qui passent par lui. Lecture seule. La liste des chemins reprend le graphe
en texte, pour le clavier et les lecteurs d'écran.
-->

<script setup lang="ts">
const props = defineProps<{ findingId: string, projectName: string }>()

const { t } = useI18n()
const { api } = useApi()

interface PathNode { purl: string, name: string, version: string | null, direct: boolean | null, target: boolean }
interface PathsOut {
  state: 'ok' | 'no-package' | 'no-sbom' | 'not-in-sbom' | 'no-graph'
  scan: { id: string, number: number } | null
  targets: PathNode[]
  nodes: PathNode[]
  paths: string[][]
  unknown_parent: string[]
  version_mismatch: boolean
  total_paths: number
  truncated: boolean
}

const data = ref<PathsOut | null>(null)
const loading = ref(false)
const failed = ref(false)
const active = ref(0)
const hovered = ref<string | null>(null)

let seq = 0
watch(() => props.findingId, async (id) => {
  const mine = ++seq
  data.value = null
  failed.value = false
  active.value = 0
  hovered.value = null
  loading.value = true
  try {
    const out = await api<PathsOut>(`/api/findings/${encodeURIComponent(id)}/paths`)
    if (mine === seq) data.value = out
  }
  catch {
    if (mine === seq) failed.value = true
  }
  finally {
    if (mine === seq) loading.value = false
  }
}, { immediate: true })

const ROOT = '\u0000app'
// Couches de haut en bas (application en haut, composant visé en bas) : le
// panneau latéral est étroit, la profondeur se lit mieux à la verticale.
const NODE_W = 124
const NODE_H = 42
const GAP_X = 12
const GAP_Y = 28
const PAD = 4
// Couloir latéral des liens qui sautent une couche, pour ne pas passer derrière un composant.
const LANE = 14

const byPurl = computed(() => new Map((data.value?.nodes ?? []).map(n => [n.purl, n])))
/** Chaque chemin complet, application en tête. */
const chains = computed(() => (data.value?.state === 'ok' ? data.value.paths : []).map(p => [ROOT, ...p]))
/** Composants transitifs dont le parent manque au SBOM : le lien depuis l'application est supposé. */
const orphans = computed(() => new Set(data.value?.unknown_parent ?? []))

interface Box { id: string, x: number, y: number, label: string, sub: string, kind: 'root' | 'target' | 'direct' | 'dep', orphan: boolean }
const layout = computed(() => {
  const level = new Map<string, number>()
  const order = new Map<string, number>()
  let seen = 0
  for (const c of chains.value) {
    c.forEach((id, i) => {
      level.set(id, Math.max(level.get(id) ?? 0, i))
      if (!order.has(id)) order.set(id, seen++)
    })
  }
  // Les composants visés ferment toujours la dernière colonne.
  const last = Math.max(0, ...level.values())
  for (const id of level.keys()) if (byPurl.value.get(id)?.target) level.set(id, last)
  const cols: string[][] = Array.from({ length: last + 1 }, () => [])
  for (const [id, l] of level) cols[l]!.push(id)
  for (const col of cols) col.sort((a, b) => order.get(a)! - order.get(b)!)
  const across = Math.max(1, ...cols.map(c => c.length))
  const width = across * NODE_W + (across - 1) * GAP_X + (PAD + LANE) * 2
  const height = cols.length * NODE_H + (cols.length - 1) * GAP_Y + PAD * 2
  const boxes = new Map<string, Box>()
  cols.forEach((col, ci) => {
    const rowW = col.length * NODE_W + (col.length - 1) * GAP_X
    const left = (width - rowW) / 2
    col.forEach((id, ri) => {
      const n = byPurl.value.get(id)
      const kind: Box['kind'] = id === ROOT ? 'root' : n?.target ? 'target' : n?.direct ? 'direct' : 'dep'
      boxes.set(id, {
        id, x: left + ri * (NODE_W + GAP_X), y: PAD + ci * (NODE_H + GAP_Y), kind,
        label: id === ROOT ? props.projectName : (n?.name ?? id),
        sub: id === ROOT ? t('findings.paths.application') : (n?.version ?? '?'),
        orphan: orphans.value.has(id),
      })
    })
  })
  const edgeSet = new Map<string, { from: string, to: string }>()
  for (const c of chains.value) for (let i = 1; i < c.length; i++) edgeSet.set(`${c[i - 1]}\n${c[i]}`, { from: c[i - 1]!, to: c[i]! })
  return { boxes: [...boxes.values()], byId: boxes, edges: [...edgeSet.entries()].map(([key, e]) => ({ key, ...e, assumed: e.from === ROOT && orphans.value.has(e.to) })), width, height }
})

/** Chemins éclairés : ceux qui passent par le composant survolé, sinon le chemin choisi. */
const lit = computed(() => {
  const h = hovered.value
  if (h && h !== ROOT) {
    const idx = chains.value.map((c, i) => (c.includes(h) ? i : -1)).filter(i => i >= 0)
    if (idx.length) return idx
  }
  return chains.value.length ? [Math.min(active.value, chains.value.length - 1)] : []
})
const litEdges = computed(() => {
  const s = new Set<string>()
  for (const i of lit.value) {
    const c = chains.value[i]!
    for (let k = 1; k < c.length; k++) s.add(`${c[k - 1]}\n${c[k]}`)
  }
  return s
})
const litNodes = computed(() => new Set(lit.value.flatMap(i => chains.value[i]!)))

function edgePath(e: { from: string, to: string }): string {
  const a = layout.value.byId.get(e.from)!
  const b = layout.value.byId.get(e.to)!
  const x1 = a.x + NODE_W / 2
  const y1 = a.y + NODE_H
  const x2 = b.x + NODE_W / 2
  const y2 = b.y
  if (b.y - a.y <= NODE_H + GAP_Y + 1) {
    const my = (y1 + y2) / 2
    return `M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}`
  }
  // Saut de couches : par le couloir du côté le plus proche, puis retour au composant.
  const lane = (x1 + x2) / 2 >= layout.value.width / 2 - 1 ? layout.value.width - PAD - LANE / 2 : PAD + LANE / 2
  const top = y1 + GAP_Y / 2
  const bottom = y2 - GAP_Y / 2
  return `M${x1},${y1} C${x1},${top} ${lane},${top} ${lane},${top + GAP_Y / 2} L${lane},${bottom - GAP_Y / 2} C${lane},${bottom} ${x2},${bottom} ${x2},${y2}`
}
function rectClass(b: Box): string {
  if (b.kind === 'target') return 'fill-error/10 stroke-error'
  const fill = b.kind === 'root' ? 'fill-(--ui-bg-accented)' : 'fill-(--ui-bg)'
  return `${fill} ${litNodes.value.has(b.id) ? 'stroke-primary' : 'stroke-(--ui-border-accented)'}`
}
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

const pathLabel = (c: string[]) => {
  const names = c.map(id => (id === ROOT ? props.projectName : byPurl.value.get(id)?.name ?? id))
  // Parent inconnu : la flèche depuis l'application est en pointillés, le texte le dit.
  return orphans.value.has(c[1] ?? '') ? `${names[0]} ⇢ ${names.slice(1).join(' → ')} (${t('findings.paths.unknownParent')})` : names.join(' → ')
}
const others = computed(() => Math.max(0, (data.value?.total_paths ?? 0) - (data.value?.paths.length ?? 0)))
const summary = computed(() => {
  const d = data.value
  if (!d || d.state !== 'ok') return ''
  const target = d.targets[0]
  return t('findings.paths.summary', { name: target?.name ?? '', count: d.paths.length, length: d.paths[0]?.length ?? 0 })
})
const fallback = computed(() => {
  const d = data.value
  if (!d) return null
  if (d.state === 'ok') return d.paths.length ? null : { text: t('findings.paths.truncated'), hint: undefined }
  const tgt = d.targets[0]
  if (d.state === 'no-graph') {
    const kind = tgt?.direct === true ? 'direct' : tgt?.direct === false ? 'transitive' : 'unknown'
    return { text: t(`findings.paths.noGraph.${kind}`, { name: tgt?.name ?? '' }), hint: t('findings.paths.noGraph.hint') }
  }
  if (d.state === 'not-in-sbom') return { text: t('findings.paths.notInSbom', { number: d.scan?.number ?? '?' }), hint: undefined }
  if (d.state === 'no-sbom') return { text: t('findings.paths.noSbom'), hint: undefined }
  return null
})
</script>

<template>
  <section
    v-if="loading || failed || (data && data.state !== 'no-package')"
    id="finding-paths"
    data-slot="dependency-path"
    class="space-y-2"
    :aria-busy="loading ? 'true' : undefined"
  >
    <div class="flex items-center gap-2">
      <UIcon
        name="i-lucide-git-fork"
        class="size-4 text-muted"
      />
      <h3 class="text-sm font-medium">
        {{ t('findings.paths.title') }}
      </h3>
      <UBadge
        v-if="data?.scan"
        size="sm"
        variant="subtle"
        color="neutral"
        class="ms-auto"
      >
        {{ t('findings.paths.fromScan', { number: data.scan.number }) }}
      </UBadge>
    </div>

    <div
      v-if="loading"
      class="space-y-2"
    >
      <UProgress
        size="xs"
        animation="carousel"
        :aria-label="t('findings.paths.loading')"
      />
      <USkeleton class="h-24 w-full" />
    </div>

    <UAlert
      v-else-if="failed"
      color="warning"
      variant="subtle"
      icon="i-lucide-triangle-alert"
      :title="t('findings.paths.failed')"
    />

    <p
      v-else-if="fallback"
      data-slot="paths-fallback"
      class="text-sm text-muted"
    >
      {{ fallback.text }}
      <span
        v-if="fallback.hint"
        class="block text-xs"
      >{{ fallback.hint }}</span>
    </p>

    <template v-else-if="data">
      <p class="text-sm text-muted">
        {{ summary }}
      </p>
      <p
        v-if="data.version_mismatch"
        class="text-xs text-warning"
        data-slot="paths-version"
      >
        {{ t('findings.paths.versionMismatch', { versions: data.targets.map(x => x.version ?? '?').join(', ') }) }}
      </p>
      <div
        class="overflow-x-auto rounded-md border border-default bg-elevated/40 p-2 focus-visible:outline-2 focus-visible:outline-primary"
        role="region"
        tabindex="0"
        :aria-label="t('findings.paths.graph')"
      >
        <svg
          :viewBox="`0 0 ${layout.width} ${layout.height}`"
          role="img"
          :aria-label="summary"
          class="block h-auto w-full"
          :style="{ maxWidth: `${layout.width}px`, minWidth: `${Math.round(layout.width * 0.85)}px` }"
          @mouseleave="hovered = null"
        >
          <path
            v-for="e in layout.edges"
            :key="e.key"
            :d="edgePath(e)"
            fill="none"
            :data-lit="litEdges.has(e.key) ? 'true' : undefined"
            :class="litEdges.has(e.key) ? 'stroke-primary' : 'stroke-(--ui-border-accented)'"
            :stroke-width="litEdges.has(e.key) ? 2.5 : 1.25"
            :stroke-dasharray="e.assumed ? '5 4' : undefined"
            :data-assumed="e.assumed ? 'true' : undefined"
          />
          <g
            v-for="b in layout.boxes"
            :key="b.id"
            :data-node="b.kind"
            :data-lit="litNodes.has(b.id) ? 'true' : undefined"
            :transform="`translate(${b.x},${b.y})`"
            :class="litNodes.has(b.id) || !lit.length ? 'opacity-100' : 'opacity-55'"
            class="transition-opacity"
            @mouseenter="hovered = b.id"
          >
            <title>{{ b.label }} {{ b.sub }}</title>
            <rect
              :width="NODE_W"
              :height="NODE_H"
              rx="8"
              :class="rectClass(b)"
              :stroke-width="litNodes.has(b.id) ? 1.75 : 1"
            />
            <text
              x="10"
              y="18"
              class="fill-(--ui-text-highlighted) text-[12px] font-medium"
            >{{ clip(b.label, 16) }}</text>
            <text
              x="10"
              y="33"
              class="fill-(--ui-text-muted) text-[11px]"
            >{{ clip(b.sub, 12) }}<tspan
              v-if="b.kind === 'direct'"
              dx="6"
            >· {{ t('findings.paths.direct') }}</tspan><tspan
              v-else-if="b.kind === 'target'"
              dx="6"
              class="fill-error"
            >· {{ t('findings.paths.vulnerable') }}</tspan></text>
          </g>
        </svg>
      </div>
      <ol
        class="space-y-1"
        :aria-label="t('findings.paths.list')"
      >
        <li
          v-for="(c, i) in chains"
          :key="i"
        >
          <button
            type="button"
            data-slot="path-choice"
            :aria-pressed="active === i ? 'true' : 'false'"
            class="w-full rounded-md px-2 py-1 text-start text-xs focus-visible:outline-2 focus-visible:outline-(--ui-primary)"
            :class="active === i ? 'bg-primary/10 text-highlighted' : 'text-muted hover:bg-elevated'"
            @click="active = i"
          >
            <span class="font-medium">{{ i === 0 ? t('findings.paths.shortest') : t('findings.paths.nth', { n: i + 1 }) }}</span>{{ ' ' }}<span class="break-words">{{ pathLabel(c) }}</span>
          </button>
        </li>
      </ol>
      <p
        v-if="others || data.truncated"
        class="text-xs text-muted"
      >
        {{ others ? t('findings.paths.others', { count: others }) : '' }}{{ others && data.truncated ? ' ' : '' }}{{ data.truncated ? t('findings.paths.truncated') : '' }}
      </p>
    </template>
  </section>
</template>
