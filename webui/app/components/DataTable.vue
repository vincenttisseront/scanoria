<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Table de données commune : prend toute la largeur disponible, le texte des
colonnes de wrap passe à la ligne au lieu de pousser la table hors de
l'écran (les autres restent sur une ligne, sauf largeur choisie plus étroite),
colonnes redimensionnables (poignée au bord droit de chaque en-tête, à la
souris, au doigt ou aux flèches du clavier ; double-clic pour revenir à la
largeur automatique) et menu « Colonnes » pour afficher ou masquer chacune.
Ces choix sont mémorisés dans le navigateur, par table (storage-key).
Sur petit écran, sans choix enregistré, les colonnes de compact-hidden
sont masquées d'office.
-->

<script setup lang="ts" generic="T">
import type { DropdownMenuItem, TableColumn, TableRow } from '@nuxt/ui'
import type { Cell, Header } from '@tanstack/vue-table'
import { h } from 'vue'

defineOptions({ inheritAttrs: false })

const props = withDefaults(defineProps<{
  data: T[]
  columns: TableColumn<T>[]
  storageKey: string
  loading?: boolean
  empty?: string
  compactHidden?: string[]
  wrap?: string[]
}>(), { loading: false, empty: undefined, compactHidden: () => [], wrap: () => [] })

const emit = defineEmits<{ select: [e: Event, row: TableRow<T>] }>()

const { t } = useI18n()

const hidden = ref<string[]>([])
const widths = ref<Record<string, number>>({})

function colId(c: TableColumn<T>): string {
  return c.id ?? String((c as { accessorKey?: unknown }).accessorKey ?? '')
}
function colLabel(c: TableColumn<T>): string {
  return typeof c.header === 'string' ? c.header : colId(c)
}
function canHide(c: TableColumn<T>): boolean {
  return c.enableHiding !== false
}

function compactDefault(): string[] {
  return props.compactHidden.length && typeof window !== 'undefined' && window.matchMedia('(max-width: 639px)').matches ? [...props.compactHidden] : []
}

onMounted(() => {
  const saved = readTablePrefs(props.storageKey)
  if (saved) {
    // seules les colonnes connues et masquables, et jamais toutes
    const hideable = new Set(props.columns.filter(canHide).map(colId))
    const ids = saved.hidden.filter(id => hideable.has(id))
    hidden.value = ids.length < props.columns.length ? ids : []
    widths.value = saved.widths
  }
  else {
    hidden.value = compactDefault()
  }
})

function sameIds(a: string[], b: string[]): boolean {
  const set = new Set(a)
  return set.size === new Set(b).size && b.every(id => set.has(id))
}

let stopResize: (() => void) | undefined
onBeforeUnmount(() => stopResize?.())

function persist() {
  writeTablePrefs(props.storageKey, { hidden: hidden.value, widths: widths.value })
}

const visibility = computed(() => Object.fromEntries(hidden.value.map(id => [id, false])))
const visibleCount = computed(() => props.columns.filter(c => !hidden.value.includes(colId(c))).length)

function toggle(id: string) {
  if (hidden.value.includes(id)) hidden.value = hidden.value.filter(v => v !== id)
  else if (visibleCount.value > 1) hidden.value = [...hidden.value, id]
  persist()
}

function reset() {
  hidden.value = compactDefault()
  widths.value = {}
  writeTablePrefs(props.storageKey, null)
}

function setWidth(id: string, px: number) {
  widths.value = { ...widths.value, [id]: Math.round(Math.min(TABLE_MAX_WIDTH, Math.max(TABLE_MIN_WIDTH, px))) }
}

function autoWidth(id: string) {
  const { [id]: _, ...rest } = widths.value
  widths.value = rest
  persist()
}

function startResize(e: PointerEvent, id: string) {
  const th = (e.currentTarget as HTMLElement).closest('th')
  if (!th || e.button !== 0) return
  e.preventDefault()
  e.stopPropagation()
  const startX = e.clientX
  const startW = th.getBoundingClientRect().width
  const dir = getComputedStyle(th).direction === 'rtl' ? -1 : 1
  const move = (ev: PointerEvent) => setWidth(id, startW + dir * (ev.clientX - startX))
  const end = () => {
    stopResize = undefined
    window.removeEventListener('pointermove', move)
    window.removeEventListener('pointerup', end)
    window.removeEventListener('pointercancel', end)
    document.body.classList.remove('select-none', 'cursor-col-resize')
    persist()
  }
  document.body.classList.add('select-none', 'cursor-col-resize')
  stopResize = end
  window.addEventListener('pointermove', move)
  window.addEventListener('pointerup', end)
  window.addEventListener('pointercancel', end)
}

function keyResize(e: KeyboardEvent, id: string) {
  if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return
  e.preventDefault()
  const th = (e.currentTarget as HTMLElement).closest('th')
  const current = widths.value[id] ?? th?.getBoundingClientRect().width ?? 120
  setWidth(id, current + (e.key === 'ArrowRight' ? 16 : -16))
  persist()
}

function widthStyle(id: string) {
  const w = widths.value[id]
  return w ? { width: `${w}px`, minWidth: `${w}px`, maxWidth: `${w}px` } : undefined
}

type HeaderFn = Exclude<TableColumn<T>['header'], string | undefined>

const tableColumns = computed<TableColumn<T>[]>(() => props.columns.map((c) => {
  const id = colId(c)
  const label = colLabel(c)
  const original = c.header
  return {
    ...c,
    id,
    header: (ctx: Parameters<HeaderFn>[0]) => h('div', { class: 'flex min-w-0 items-center pe-2' }, [
      h('span', { class: 'min-w-0 truncate' }, [typeof original === 'function' ? original(ctx) : (original ?? '')]),
      h('span', {
        'role': 'separator',
        'aria-orientation': 'vertical',
        'aria-label': t('table.resize', { column: label }),
        'aria-valuenow': widths.value[id],
        'aria-valuemin': TABLE_MIN_WIDTH,
        'aria-valuemax': TABLE_MAX_WIDTH,
        'tabindex': 0,
        'title': t('table.resizeHelp'),
        'data-testid': `resize-${id}`,
        'class': 'group absolute inset-y-0 end-0 flex w-3 cursor-col-resize touch-none select-none justify-center outline-none',
        'onPointerdown': (e: PointerEvent) => startResize(e, id),
        'onKeydown': (e: KeyboardEvent) => keyResize(e, id),
        'onDblclick': () => autoWidth(id),
        'onClick': (e: Event) => e.stopPropagation(),
      }, [h('span', { class: 'my-2 w-px bg-default transition-colors group-hover:w-0.5 group-hover:bg-primary group-focus-visible:w-0.5 group-focus-visible:bg-primary' })]),
    ]),
    meta: {
      ...c.meta,
      class: {
        ...c.meta?.class,
        th: (header: Header<T, unknown>) => [
          typeof c.meta?.class?.th === 'function' ? c.meta.class.th(header) : c.meta?.class?.th,
          widths.value[id] ? 'overflow-hidden' : '',
        ].filter(Boolean).join(' '),
        td: (cell: Cell<T, unknown>) => [
          typeof c.meta?.class?.td === 'function' ? c.meta.class.td(cell) : c.meta?.class?.td,
          widths.value[id] ? 'whitespace-normal break-words' : props.wrap.includes(id) ? 'whitespace-normal break-words min-w-40' : 'max-sm:whitespace-normal max-sm:break-words',
        ].filter(Boolean).join(' '),
      },
      style: {
        ...c.meta?.style,
        th: () => widthStyle(id),
        td: () => widthStyle(id),
      },
    },
  } as unknown as TableColumn<T>
}))

const menuItems = computed<DropdownMenuItem[][]>(() => [
  [
    { label: t('table.showColumns'), type: 'label' },
    ...props.columns.filter(canHide).map((c) => {
      const id = colId(c)
      const shown = !hidden.value.includes(id)
      return {
        label: colLabel(c),
        type: 'checkbox' as const,
        checked: shown,
        disabled: shown && visibleCount.value <= 1,
        onSelect: (e: Event) => {
          e.preventDefault()
          toggle(id)
        },
      }
    }),
  ],
  [
    {
      label: t('table.reset'),
      icon: 'i-lucide-rotate-ccw',
      disabled: !Object.keys(widths.value).length && sameIds(hidden.value, compactDefault()),
      onSelect: () => reset(),
    },
  ],
])
</script>

<template>
  <div class="space-y-2">
    <div class="flex items-center justify-between gap-2">
      <div class="min-w-0">
        <slot name="toolbar" />
      </div>
      <UDropdownMenu
        :items="menuItems"
        :content="{ align: 'end' }"
      >
        <UButton
          size="xs"
          color="neutral"
          variant="outline"
          icon="i-lucide-columns-3"
          :label="t('table.columns')"
          data-testid="table-columns"
        />
      </UDropdownMenu>
    </div>
    <UTable
      v-bind="$attrs"
      :data="data"
      :columns="tableColumns"
      :column-visibility="visibility"
      :loading="loading"
      :empty="empty"
      :ui="{ th: 'relative px-3', td: 'px-3' }"
      @select="(e: Event, row: TableRow<T>) => emit('select', e, row)"
    />
  </div>
</template>
