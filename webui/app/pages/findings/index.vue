<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Résultats unifiés (§ 6.3) : liste filtrée et paginée côté serveur, vue par
projet, détail dans un panneau latéral avec le tri (operator), le suivi des
secrets (F7) et la mise en évidence des paquets malveillants (H4). Les
filtres se lisent dans l'adresse (?project_id=…&scan_id=…&secret=true…).
Tout texte venu d'un scanner est affiché comme texte, jamais comme HTML.
-->

<script setup lang="ts">
import type { TableColumn, TableRow } from '@nuxt/ui'
import { h, resolveComponent } from 'vue'
import { CATEGORIES, FINDING_STATUSES, SEVERITIES } from '#shared/analysis'
import { SCOPE_FILTERS, type ScopeInfo } from '#shared/scope'
import { CALL_STATES, type VulnerableCall } from '#shared/vulnerable-call'
import { PROOF_FILTERS, type Proof, type ProofLevel } from '#shared/proofs'
import { VALIDITY_GROUPS, type SecretValidity } from '#shared/secret-validity'

// 1.4.9 : raisons qui masquent un résultat de la vue « À corriger » (server/findings/todo-view.ts).
const MASK_REASONS = ['to-revoke', 'awaiting-fix', 'annotated', 'not-applicable', 'demoted', 'already-fixed', 'dev-only', 'practice', 'minor', 'closed'] as const
// Raisons montrées sur la ligne : les autres se lisent déjà dans le statut, la gravité ou la catégorie.
const SHOWN_REASONS = ['to-revoke', 'awaiting-fix', 'annotated', 'not-applicable', 'demoted', 'already-fixed', 'dev-only', 'practice'] as const
const shownReason = (r: string | null | undefined) => SHOWN_REASONS.find(v => v === r) ?? null
type MaskReason = typeof MASK_REASONS[number]

const { t, te } = useI18n()
useHead({ title: computed(() => t('findings.title')) })

const route = useRoute()
const { api, errorToast } = useApi()
const session = useSession()
const toast = useToast()
const fmt = useFormat()

interface Pkg { ecosystem: string | null, name: string, version: string | null, fixed: string[] }
interface FindingRow {
  id: string
  project_id: string
  project_slug: string
  project_name: string
  fingerprint: string
  tool: string
  rule_id: string
  category: string
  severity: string
  native_severity: string | null
  title: string
  path: string | null
  start_line: number | null
  vuln_ids: string[]
  package: Pkg | null
  malicious: boolean
  secret_type: string | null
  secret_state: string | null
  /** 1.6.3 (Q6) : validité relevée hors ligne ; null sans conclusion. */
  secret_validity?: SecretValidity | null
  scope?: ScopeInfo | null
  /** 1.6.8 (Q5) : fonction vulnérable cherchée dans le code. */
  vulnerable_call?: VulnerableCall | null
  /** 1.6.14 (Q10) : constaté aussi sur l'application en ligne. */
  proof?: ProofLevel | null
  proofs?: Proof[]
  status: string
  status_until: string | null
  is_new: boolean
  first_seen_at: string
  updated_at: string
  // 0.5 (chantier C) : EPSS et KEV (H3), groupe de résultats recoupés (F16).
  epss?: number | null
  epss_percentile?: number | null
  kev?: boolean
  kev_added?: string | null
  criticality?: number | null
  critical_zones?: string[]
  // 1.3.1 (W7, W14) : maturité d'exploitation (0–3), exploitée (KEV, EUVD, SSVC), indice de menace.
  maturity?: number | null
  exploited?: boolean
  threat?: number | null
  group?: { confirmations: number, tools: string[], members: { id: string, tool: string, severity: string, status: string }[] } | null
  // 0.6 (J6) : résultat externe et sa source.
  origin?: 'module' | 'external' | 'ai'
  external_source?: { tool: string, version: string | null, format: string, uploaded_via: string } | null
  // 0.7 (B) : responsables CODEOWNERS (F6) et règle de tri en masse (F4).
  owners?: string[]
  triage_rule_id?: string | null
  // 1.1.11 : vu seulement dans l'historique Git, et commit où l'outil l'a vu.
  historical?: boolean
  origin_commit?: string | null
  mask_reason?: MaskReason | null
  // 1.4.19 : pourquoi la règle ne s'applique pas à cette ligne.
  not_applicable?: string | null
  // 1.4.11 : vulnérabilités réunies sur la ligne d'un composant.
  component?: { vulnerabilities: number, vuln_ids: string[], tools: string[], fix_version: string | null }
}
interface FindingDetail extends FindingRow {
  /** 1.6.1 (Q1) : chemin de la donnée, de l'entrée au puits. */
  data_flow?: { kind: 'source' | 'step' | 'call' | 'sink', path: string, line: number, snippet: string }[] | null
  /** 1.5.0 (Q9) : jugements des personnes sur cette règle, dans ce projet. */
  rule_reliability?: { real: number, false_positive: number, state: 'noisy' | 'mixed' | 'reliable' | 'learning' } | null
  message: string | null
  end_line: number | null
  snippet: string | null
  cwe: string[]
  status_reason: string | null
  status_by: string | null
  status_at: string | null
  secret_state_by: string | null
  secret_state_at: string | null
  first_commit: string | null
  last_commit: string | null
  accepted_expired: boolean
  revoke_pending_days: number | null
  scans: { id: string, number: number, ref: string, is_new: boolean, queued_at: string }[]
}
interface SummaryRow {
  project_id: string
  project_slug: string
  project_name: string
  open: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  secrets_to_revoke: number
  malicious: number
}

const PAGE = 50
const page = ref(1)
const q = route.query
const str = (v: unknown) => (typeof v === 'string' ? v : '')
const filters = reactive({
  project_id: str(q.project_id) || 'all',
  scan_id: str(q.scan_id),
  tool: str(q.tool),
  severity: str(q.severity) || 'all',
  category: str(q.category) || 'all',
  // 1.4.9 : « todo » (À corriger) par défaut ; une raison de masquage se choisit ici aussi.
  status: str(q.status) || (str(q.scan_id) ? 'all' : 'todo'),
  q: str(q.q),
  is_new: q.is_new === 'true',
  secret: q.secret === 'true',
  validity: VALIDITY_GROUPS.some(g => g === q.validity) ? str(q.validity) : 'all',
  scope: SCOPE_FILTERS.some(g => g === q.scope) ? str(q.scope) : 'all',
  call: CALL_STATES.some(g => g === q.call) ? str(q.call) : 'all',
  proof: PROOF_FILTERS.some(g => g === q.proof) ? str(q.proof) : 'all',
  malicious: q.malicious === 'true',
  epss_min: ['0.01', '0.1', '0.5'].includes(str(q.epss_min)) ? str(q.epss_min) : 'all',
  kev: q.kev === 'true',
  grouped: q.grouped !== 'false',
  // 1.4.11 : une ligne par composant à mettre à jour.
  by_package: q.by_package !== 'false',
  origin: ['module', 'external', 'ai'].includes(str(q.origin)) ? str(q.origin) : 'all',
  // F6 (0.7) : « Mes résultats » et responsable CODEOWNERS.
  mine: q.mine === 'true',
  owner: str(q.owner).slice(0, 255),
  // 1.1.26 : bruit des tests (analyse de code déclassée par le gate) masqué par défaut.
  tests: (['show', 'only'] as const).find(v => v === q.tests) ?? 'hide' as 'hide' | 'show' | 'only',
})
// 1.1 : vue regroupée (fichier, module, gravité) ; un groupe choisi filtre la liste.
type GroupBy = 'none' | 'file' | 'tool' | 'severity'
const groupBy = ref<GroupBy>((['file', 'tool', 'severity'] as const).find(v => v === q.group_by) ?? 'none')
const groupByItems = computed(() => (['none', 'file', 'tool', 'severity'] as const).map(v => ({ label: t(`findings.groups.by.${v}`), value: v })))
const groupQuery = computed<Record<string, unknown>>(() => {
  const { limit: _l, offset: _o, grouped: _g, by_package: _p, ...rest } = query()
  return rest
})
function pickGroup(by: Exclude<GroupBy, 'none'>, key: string) {
  if (by === 'tool') filters.tool = key
  else if (by === 'severity') filters.severity = key
  else filters.q = key.slice(0, 200)
  groupBy.value = 'none'
}
const items = ref<FindingRow[]>([])
const total = ref(0)
const testsHidden = ref(0)
const masked = ref<Partial<Record<MaskReason, number>>>({})
const maskedList = computed(() => MASK_REASONS.filter(r => (masked.value[r] ?? 0) > 0))
const maskedTotal = computed(() => maskedList.value.reduce((n, r) => n + masked.value[r]!, 0))
const isView = (v: string) => v === 'todo' || (MASK_REASONS as readonly string[]).includes(v)
const loading = ref(false)
const summary = ref<SummaryRow[]>([])
// Synthèse pas encore lue (squelette) ou en échec (tirets au lieu de zéros).
const summaryState = ref<'loading' | 'ready' | 'error'>('loading')

async function loadSummary() {
  try {
    summary.value = (await api<{ projects: SummaryRow[] }>('/api/findings/summary')).projects
    summaryState.value = 'ready'
  }
  catch (err) {
    summaryState.value = 'error'
    toast.add(errorToast(err))
  }
}

const TOOL_ID = /^[a-z0-9][a-z0-9-]{1,40}$/
function query(): Record<string, unknown> {
  const out: Record<string, unknown> = { limit: PAGE, offset: (page.value - 1) * PAGE }
  if (filters.project_id !== 'all') out.project_id = filters.project_id
  if (filters.scan_id) out.scan_id = filters.scan_id
  if (TOOL_ID.test(filters.tool.trim())) out.tool = filters.tool.trim()
  if (filters.severity !== 'all') out.severity = filters.severity
  if (filters.category !== 'all') out.category = filters.category
  if (isView(filters.status)) out.view = filters.status
  else if (filters.status === 'open') out.status = 'new,confirmed'
  else if (filters.status === 'all') out.view = 'all'
  else out.status = filters.status
  if (filters.q.trim()) out.q = filters.q.trim().slice(0, 200)
  if (filters.is_new) out.is_new = 'true'
  if (filters.secret) out.secret = 'true'
  if (filters.malicious) out.malicious = 'true'
  if (filters.validity !== 'all') out.validity = filters.validity
  if (filters.scope !== 'all') out.scope = filters.scope
  if (filters.call !== 'all') out.call = filters.call
  if (filters.proof !== 'all') out.proof = filters.proof
  if (filters.epss_min !== 'all') out.epss_min = filters.epss_min
  if (filters.kev) out.kev = 'true'
  if (filters.grouped) out.grouped = 'true'
  if (filters.grouped && filters.by_package) out.by_package = 'true'
  if (filters.origin !== 'all') out.origin = filters.origin
  if (filters.mine) out.mine = 'true'
  if (filters.owner.trim()) out.owner = filters.owner.trim()
  if (filters.tests !== 'hide') out.tests = filters.tests
  return out
}

// Seule la réponse de la dernière requête est affichée (filtres changés en cours de route).
let loadSeq = 0
async function load() {
  const seq = ++loadSeq
  loading.value = true
  try {
    const res = await api<{ items: FindingRow[], total: number, tests_hidden?: number, masked?: Partial<Record<MaskReason, number>> }>('/api/findings', { query: query() })
    if (seq !== loadSeq) return
    items.value = res.items
    total.value = res.total
    testsHidden.value = res.tests_hidden ?? 0
    masked.value = res.masked ?? {}
    void loadSuggestions(res.items)
  }
  catch (err) {
    if (seq === loadSeq) toast.add(errorToast(err))
  }
  finally {
    if (seq === loadSeq) loading.value = false
  }
}
// Pré-tri suggéré par IA (I3) à côté du statut « nouveau » : indice seulement,
// le statut ne change que par un clic. Rien sans connecteur.
const suggestions = ref<Record<string, { value: string }>>({})
/** Connecteur IA actif : sans lui, le lien vers les contre-expertises (Q8) reste masqué. */
const aiEnabled = ref(false)
async function loadSuggestions(rows: FindingRow[]) {
  // Sans nouveau résultat, un seul identifiant suffit pour savoir si le connecteur est actif.
  const fresh = rows.filter(r => r.status === 'new')
  const ids = (fresh.length ? fresh : rows.slice(0, 1)).map(r => r.id)
  if (!ids.length) {
    suggestions.value = {}
    return
  }
  try {
    const r = await api<{ enabled?: boolean, items: Record<string, { value: string }> }>('/api/ai/suggestions', { query: { kind: 'triage-finding', ids: ids.join(',') } })
    aiEnabled.value = r.enabled === true
    suggestions.value = r.items
  }
  catch {
    suggestions.value = {}
  }
}
const SUGGESTION_COLORS: Record<string, 'success' | 'warning' | 'error'> = { 'likely-false-positive': 'success', 'to-confirm': 'warning', 'likely-true-positive': 'error' }

const reloading = ref(false)
async function reloadAll() {
  reloading.value = true
  try {
    await Promise.all([load(), loadSummary()])
  }
  finally {
    reloading.value = false
  }
}
onMounted(reloadAll)
watch(page, load)
let debounce: ReturnType<typeof setTimeout> | undefined
watch(filters, () => {
  clearTimeout(debounce)
  debounce = setTimeout(() => {
    if (page.value !== 1) page.value = 1
    else void load()
  }, 300)
})
onBeforeUnmount(() => clearTimeout(debounce))

function resetFilters() {
  Object.assign(filters, { project_id: 'all', scan_id: '', tool: '', severity: 'all', category: 'all', status: 'todo', q: '', is_new: false, secret: false, validity: 'all', scope: 'all', call: 'all', proof: 'all', malicious: false, epss_min: 'all', kev: false, grouped: true, by_package: true, origin: 'all', mine: false, owner: '', tests: 'hide' })
}

/**
 * Filtres proposés par la recherche en langage naturel (I8), déjà revalidés
 * par le serveur et relus par la personne : ils remplacent les filtres de la
 * page, qui restent modifiables, puis la liste se recharge comme d'habitude.
 */
function applyNl(nl: Record<string, string>) {
  resetFilters()
  const pick = <T extends string>(v: string | undefined, allowed: readonly T[]) => (v && v.split(',').every(x => (allowed as readonly string[]).includes(x)) ? v : undefined)
  if (nl.project_id) filters.project_id = nl.project_id
  if (nl.tool) filters.tool = nl.tool
  filters.severity = pick(nl.severity, SEVERITIES) ?? 'all'
  if (pick(nl.category, CATEGORIES)) filters.category = nl.category!
  const status = pick(nl.status, FINDING_STATUSES)
  filters.status = status === 'new,confirmed' || status === 'confirmed,new' ? 'open' : status ?? 'open'
  if (nl.q) filters.q = nl.q
  filters.is_new = nl.is_new === 'true'
  filters.secret = nl.secret === 'true'
  filters.malicious = nl.malicious === 'true'
  filters.kev = nl.kev === 'true'
  if (nl.epss_min && ['0.01', '0.1', '0.5'].includes(nl.epss_min)) filters.epss_min = nl.epss_min
  if (nl.origin && ['module', 'external'].includes(nl.origin)) filters.origin = nl.origin
}

const totals = computed(() => summary.value.reduce((acc, p) => ({
  malicious: acc.malicious + p.malicious,
  secrets: acc.secrets + p.secrets_to_revoke,
}), { malicious: 0, secrets: 0 }))

const projectItems = computed(() => [
  { label: t('findings.filters.allProjects'), value: 'all' },
  ...summary.value.map(p => ({ label: p.project_name, value: p.project_id })),
])
// Liste de valeurs posée par la recherche en langage naturel (I8) : proposée telle quelle.
const listItem = (v: string, prefix: string) => (v.includes(',') ? [{ label: v.split(',').map(x => t(`${prefix}.${x}`)).join(' + '), value: v }] : [])
const severityItems = computed(() => [
  { label: t('findings.filters.allSeverities'), value: 'all' },
  ...SEVERITIES.map(s => ({ label: t(`findings.severity.${s}`), value: s })),
  ...listItem(filters.severity, 'findings.severity'),
])
const categoryItems = computed(() => [
  { label: t('findings.filters.all'), value: 'all' },
  ...CATEGORIES.map(c => ({ label: t(`findings.categories.${c}`), value: c })),
])
const statusItems = computed(() => [
  { label: t('findings.view.todo'), value: 'todo' },
  { label: `${t('findings.status.new')} + ${t('findings.status.confirmed')}`, value: 'open' },
  { label: t('findings.filters.all'), value: 'all' },
  ...FINDING_STATUSES.map(s => ({ label: t(`findings.status.${s}`), value: s })),
  ...MASK_REASONS.map(r => ({ label: t(`findings.view.${r}`), value: r })),
  ...(filters.status === 'open' || isView(filters.status) ? [] : listItem(filters.status, 'findings.status')),
])

const originItems = computed(() => [
  { label: t('findings.filters.all'), value: 'all' },
  { label: t('external.origin.module'), value: 'module' },
  { label: t('external.origin.external'), value: 'external' },
  { label: t('external.origin.ai'), value: 'ai' },
])
const categoryLabel = (c: string) => (te(`findings.categories.${c}`) ? t(`findings.categories.${c}`) : c)
const location = (r: { path: string | null, start_line: number | null, package: Pkg | null }) =>
  r.package ? `${r.package.name}@${r.package.version ?? '?'}` : r.path ? `${r.path}${r.start_line ? `:${r.start_line}` : ''}` : '—'
const statusColor = (s: string) => (s === 'new' ? 'warning' : s === 'confirmed' ? 'error' : s === 'fixed' ? 'success' : 'neutral')

const UBadge = resolveComponent('UBadge')
const UIcon = resolveComponent('UIcon')
const SeverityBadge = resolveComponent('FindingsSeverityBadge')
const ScopeBadge = resolveComponent('FindingsScope')
const ProofBadge = resolveComponent('FindingsProofs')
const CallBadge = resolveComponent('FindingsVulnerableCall')
const SecretValidityBadge = resolveComponent('FindingsSecretValidity')
const IntelBadges = resolveComponent('FindingsIntelBadges')
const CorrelationBadge = resolveComponent('FindingsCorrelationBadge')
const ExternalBadge = resolveComponent('FindingsExternalBadge')
const AiOriginBadge = resolveComponent('FindingsAiOriginBadge')
const Glossary = resolveComponent('GlossaryTerm')
// En-tête de colonne avec info-bulle du glossaire.
const withTerm = (label: string, term: string) => () => h('span', { class: 'inline-flex items-center gap-1' }, [label, h(Glossary, { term, icon: true })])
// Ligne secondaire sous le titre : icône discrète et texte.
const meta = (icon: string, text: string, mono = false) => h('span', { class: 'inline-flex min-w-0 items-center gap-1' }, [
  h(UIcon, { 'name': icon, 'class': 'size-3.5 shrink-0 text-dimmed', 'aria-hidden': 'true' }),
  h('span', { class: mono ? 'truncate font-mono' : 'truncate' }, text),
])
// 1.4.11 : « 22 vulnérabilités, corrigées en 8.0.2 » ; un clic les affiche une par une.
const componentBadge = (r: FindingRow) => {
  const c = r.component
  if (!c || c.vulnerabilities < 2) return null
  return h(UBadge, {
    'as': 'button', 'type': 'button', 'color': 'primary', 'variant': 'soft', 'size': 'sm', 'icon': 'i-lucide-layers', 'class': 'cursor-pointer',
    'label': c.fix_version ? t('findings.component.fixed', { count: c.vulnerabilities, version: c.fix_version }) : t('findings.component.count', { count: c.vulnerabilities }),
    'title': t('findings.component.help'), 'data-testid': 'component-badge',
    'onClick': (e: Event) => {
      e.stopPropagation()
      filters.by_package = false
      filters.project_id = r.project_id
      filters.q = r.package!.name.slice(0, 200)
    },
  })
}
// 1.1.7 : colonnes alignées. Le titre tient sur deux lignes (texte entier en
// info-bulle) ; projet et emplacement passent dessous, en texte secondaire.
// Le titre est un bouton : le détail s'ouvre aussi au clavier (Entrée, Espace) ;
// le tableau ignore le clic d'un bouton, qui ouvre donc le détail lui-même.
const columns = computed<TableColumn<FindingRow>[]>(() => [
  {
    accessorKey: 'severity',
    header: t('findings.columns.severity'),
    meta: { class: { th: 'w-28', td: 'align-top' } },
    cell: ({ row }) => h(SeverityBadge, { severity: row.original.severity }),
  },
  {
    id: 'title',
    header: t('findings.columns.title'),
    meta: { class: { td: 'min-w-52 sm:min-w-72 whitespace-normal align-top' } },
    cell: ({ row }) => {
      const r = row.original
      const flags = [
        r.malicious ? h(UBadge, { color: 'error', variant: 'solid', size: 'sm', icon: 'i-lucide-skull', label: t('findings.badges.malicious') }) : null,
        r.secret_type ? h(UBadge, { color: 'warning', variant: 'soft', size: 'sm', icon: 'i-lucide-key-round', label: t('findings.badges.secret') }) : null,
        r.secret_type && r.secret_validity ? h(SecretValidityBadge, { validity: r.secret_validity, compact: true }) : null,
        r.proof ? h(ProofBadge, { level: r.proof }) : null,
        r.vulnerable_call?.state === 'called' ? h(CallBadge, { call: r.vulnerable_call, compact: true }) : null,
        r.scope && r.scope.scope !== 'production' ? h(ScopeBadge, { scope: r.scope, compact: true }) : null,
        r.is_new ? h(UBadge, { color: 'info', variant: 'soft', size: 'sm', label: t('findings.badges.new') }) : null,
      ].filter(Boolean)
      return h('div', { class: 'flex min-w-0 flex-col gap-1.5' }, [
        h('button', {
          'type': 'button',
          'class': 'line-clamp-2 text-start text-sm font-medium leading-snug break-words text-highlighted rounded-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary',
          'title': r.title,
          'data-testid': 'finding-title',
          'onClick': () => void openDetail(r.id),
        }, r.title),
        h('div', { class: 'flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted' }, [
          ...flags,
          componentBadge(r),
          filters.project_id === 'all' ? meta('i-lucide-folder-git-2', r.project_name) : null,
          meta(r.package ? 'i-lucide-package' : 'i-lucide-file-code', location(r), true),
        ]),
      ])
    },
  },
  {
    accessorKey: 'tool',
    header: t('findings.columns.tool'),
    meta: { class: { th: 'hidden md:table-cell', td: 'hidden md:table-cell align-top' } },
    cell: ({ row }) => h('div', { class: 'flex flex-wrap items-center gap-1.5' }, [
      h('span', { class: 'font-mono text-xs text-toned' }, row.original.tool),
      h(CorrelationBadge, { group: row.original.group, compact: true }),
      h(ExternalBadge, { origin: row.original.origin, source: row.original.external_source }),
      h(AiOriginBadge, { origin: row.original.origin }),
    ]),
  },
  {
    id: 'intel',
    header: withTerm(t('intel.epss'), 'epss'),
    meta: { class: { th: 'hidden lg:table-cell', td: 'hidden lg:table-cell align-top' } },
    cell: ({ row }) => h(IntelBadges, { epss: row.original.epss, epssPercentile: row.original.epss_percentile, kev: row.original.kev, kevAdded: row.original.kev_added, criticality: row.original.criticality, criticalZones: row.original.critical_zones, maturity: row.original.maturity, exploited: row.original.exploited, threat: row.original.threat }),
  },
  {
    accessorKey: 'status',
    header: withTerm(t('findings.columns.status'), 'triage'),
    meta: { class: { td: 'align-top' } },
    cell: ({ row }) => {
      const status = h(UBadge, { color: statusColor(row.original.status), variant: 'soft', label: t(`findings.status.${row.original.status}`) })
      const why = shownReason(row.original.mask_reason)
      if (why) {
        return h('div', { class: 'flex flex-col items-start gap-1' }, [
          status,
          h(UBadge, { 'color': 'neutral', 'variant': 'outline', 'size': 'sm', 'label': t(`findings.view.${why}`), 'title': t(`findings.view.help.${why}`), 'data-testid': 'mask-reason' }),
        ])
      }
      const s = row.original.status === 'new' ? suggestions.value[row.original.id] : undefined
      if (!s || !SUGGESTION_COLORS[s.value]) return status
      return h('div', { class: 'flex flex-col items-start gap-1' }, [
        status,
        h(UBadge, {
          'color': SUGGESTION_COLORS[s.value], 'variant': 'outline', 'size': 'sm', 'icon': 'i-lucide-sparkles',
          'label': t('ai.triage.badge', { value: t(`ai.triage.${s.value}`) }), 'title': t('ai.triage.help'), 'data-testid': 'ai-triage-badge',
        }),
      ])
    },
  },
])

// --- Synthèse, filtres secondaires et puces des filtres actifs (1.1.7) ---
const severityCounts = computed(() => {
  const rows = filters.project_id === 'all' ? summary.value : summary.value.filter(p => p.project_id === filters.project_id)
  return Object.fromEntries(SEVERITIES.map(s => [s, rows.reduce((n, p) => n + p[s], 0)])) as Record<(typeof SEVERITIES)[number], number>
})
const ADVANCED = ['category', 'origin', 'tool', 'is_new', 'secret', 'validity', 'scope', 'call', 'proof', 'malicious', 'mine', 'epss_min', 'kev', 'grouped', 'by_package'] as const
const isActive = (k: (typeof ADVANCED)[number]) => {
  const v = filters[k]
  return k === 'grouped' || k === 'by_package' ? v === false : typeof v === 'boolean' ? v : k === 'tool' ? TOOL_ID.test(String(v).trim()) : v !== 'all'
}
const advancedCount = computed(() => ADVANCED.filter(isActive).length)
const moreOpen = ref(advancedCount.value > 0)
const byProjectOpen = ref(false)

function statusText(s: string): string {
  if (s === 'all') return t('findings.filters.all')
  if (isView(s)) return t(`findings.view.${s}`)
  return (s === 'open' ? 'new,confirmed' : s).split(',').map(x => t(`findings.status.${x}`)).join(', ')
}

interface Chip { key: string, label: string, clear: () => void }
const chips = computed<Chip[]>(() => {
  const out: Chip[] = []
  const add = (key: string, label: string, clear: () => void) => out.push({ key, label, clear })
  const projectName = summary.value.find(p => p.project_id === filters.project_id)?.project_name
  if (filters.project_id !== 'all') add('project_id', `${t('findings.filters.project')} : ${projectName ?? filters.project_id.slice(0, 8)}`, () => (filters.project_id = 'all'))
  if (filters.scan_id) add('scan_id', t('findings.chips.scan'), () => (filters.scan_id = ''))
  if (filters.severity !== 'all') add('severity', `${t('findings.filters.severity')} : ${filters.severity.split(',').map(s => t(`findings.severity.${s}`)).join(', ')}`, () => (filters.severity = 'all'))
  if (filters.status !== 'todo') add('status', `${t('findings.filters.status')} : ${statusText(filters.status)}`, () => (filters.status = 'todo'))
  if (filters.q.trim()) add('q', `« ${filters.q.trim()} »`, () => (filters.q = ''))
  if (filters.category !== 'all') add('category', `${t('findings.filters.category')} : ${categoryLabel(filters.category)}`, () => (filters.category = 'all'))
  if (filters.origin !== 'all') add('origin', `${t('external.origin.label')} : ${t(`external.origin.${filters.origin}`)}`, () => (filters.origin = 'all'))
  if (TOOL_ID.test(filters.tool.trim())) add('tool', `${t('findings.filters.tool')} : ${filters.tool.trim()}`, () => (filters.tool = ''))
  if (filters.is_new) add('is_new', t('findings.filters.onlyNew'), () => (filters.is_new = false))
  if (filters.secret) add('secret', t('findings.filters.onlySecrets'), () => (filters.secret = false))
  if (filters.validity !== 'all') add('validity', t(`findings.validity.group.${filters.validity}`), () => (filters.validity = 'all'))
  if (filters.scope !== 'all') add('scope', `${t('findings.scope.filter')} : ${t(`findings.scope.name.${filters.scope}`)}`, () => (filters.scope = 'all'))
  if (filters.call !== 'all') add('call', t(`findings.call.filterName.${filters.call}`), () => (filters.call = 'all'))
  if (filters.proof !== 'all') add('proof', t(`findings.proof.filterName.${filters.proof}`), () => (filters.proof = 'all'))
  if (filters.malicious) add('malicious', t('findings.filters.onlyMalicious'), () => (filters.malicious = false))
  if (filters.mine) add('mine', t('triage.owners.mine'), () => (filters.mine = false))
  if (filters.owner) add('owner', t('triage.owners.filtered', { owner: filters.owner }), () => (filters.owner = ''))
  if (filters.epss_min !== 'all') add('epss_min', `${t('intel.epss')} ${t('intel.filters.epssFrom', { pct: `${Number(filters.epss_min) * 100} %` })}`, () => (filters.epss_min = 'all'))
  if (filters.kev) add('kev', t('intel.kev'), () => (filters.kev = false))
  if (!filters.grouped) add('grouped', t('findings.chips.ungrouped'), () => (filters.grouped = true))
  if (filters.grouped && !filters.by_package) add('by_package', t('findings.chips.byVulnerability'), () => (filters.by_package = true))
  if (filters.tests !== 'hide') add('tests', t(`findings.tests.chip.${filters.tests}`), () => (filters.tests = 'hide'))
  return out
})

// --- Détail et tri ---
const detail = ref<FindingDetail | null>(null)
const reliabilityText = computed(() => {
  const r = detail.value?.rule_reliability
  return r && r.state !== 'learning' ? t(`reliability.finding.${r.state}`, { fp: r.false_positive, real: r.real, judged: r.real + r.false_positive }) : ''
})
const detailOpen = ref(false)
const detailLoading = ref(false)
let openingId: string | null = null
async function openDetail(id: string) {
  detailOpen.value = true
  // Même résultat déjà affiché ou en cours de lecture : rien à relire.
  if (openingId === id || (detail.value?.id === id && !detailLoading.value)) return
  openingId = id
  detailLoading.value = true
  try {
    const d = await api<FindingDetail>(`/api/findings/${id}`)
    if (openingId === id) detail.value = d
  }
  catch (err) {
    // Seule l'ouverture en cours compte : l'échec d'une ouverture dépassée ne ferme rien.
    if (openingId === id) {
      toast.add(errorToast(err))
      detailOpen.value = false
    }
  }
  finally {
    if (openingId === id) {
      openingId = null
      detailLoading.value = false
    }
  }
}

// Fiche (panneau latéral) : passage au résultat voisin de la liste sans la
// quitter (boutons, touches J et K), adresse partageable (?finding=<id>),
// ligne de la liste mise en évidence, repères renvoyant à leur section.
const detailIndex = computed(() => (detail.value ? items.value.findIndex(r => r.id === detail.value!.id) : -1))
// Jamais derrière une modale ouverte sur la fiche (motif, révocation…) : la
// décision en cours doit rester sur le résultat pour lequel elle a été ouverte.
const modalOpen = () => reasonOpen.value || revokeOpen.value || document.querySelectorAll('[role="dialog"], [role="alertdialog"]').length > 1
function step(delta: 1 | -1) {
  const next = items.value[detailIndex.value + delta]
  if (detailOpen.value && detailIndex.value >= 0 && next && !modalOpen()) void openDetail(next.id)
}
// Touches J et K actives seulement quand la fiche est ouverte, hors des champs et des listes.
const stepKey = (delta: 1 | -1) => () => {
  if (document.activeElement?.tagName !== 'SELECT') step(delta)
}
defineShortcuts(computed(() => (detailOpen.value ? { j: stepKey(1), k: stepKey(-1) } : {})))
let pushedFinding: string | null = null
watch(() => (detailOpen.value ? detail.value?.id : null), (id) => {
  const current = typeof route.query.finding === 'string' ? route.query.finding : null
  if ((id ?? null) === current || (!id && detailLoading.value)) return
  pushedFinding = id ?? null
  const { finding: _drop, ...rest } = route.query
  void navigateTo({ path: route.path, query: id ? { ...rest, finding: id } : rest }, { replace: true })
})
async function copyLink() {
  if (!detail.value) return
  try {
    await navigator.clipboard.writeText(`${window.location.origin}/findings?finding=${detail.value.id}`)
    toast.add({ title: t('findings.nav.linkCopied'), color: 'success' })
  }
  catch (err) {
    toast.add(errorToast(err))
  }
}
function jump(section: string) {
  const el = document.getElementById(`finding-${section}`)
  if (!el) return
  el.scrollIntoView({ behavior: 'smooth', block: 'start' })
  el.classList.add('ring-2', 'ring-primary/40')
  setTimeout(() => el.classList.remove('ring-2', 'ring-primary/40'), 1500)
}
const tableMeta = {
  class: {
    tr: (row: TableRow<FindingRow>) => (detailOpen.value && row.original.id === detail.value?.id ? 'bg-primary/5 shadow-[inset_3px_0_0_var(--ui-primary)]' : ''),
  },
}
// H9 : lien d'un ticket vers le résultat (?finding=<id>).
function onSelect(_e: Event, row: TableRow<FindingRow>) {
  void openDetail(row.original.id)
}

// 0.9 (E, I21) : lien direct vers un résultat (citations de l'assistant), et
// contexte de l'assistant fixé sur le résultat dont le détail est ouvert.
const assistant = useAssistant()
const FINDING_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
watch(() => (detailOpen.value ? detail.value?.id : null), id => assistant.setPageContext(id ? { type: 'finding', id } : null))
watch(() => route.query.finding, (f) => {
  // Adresse posée par la page elle-même (fiche ouverte) : rien à rouvrir.
  if (typeof f === 'string' && f !== pushedFinding && FINDING_ID.test(f)) void openDetail(f)
}, { immediate: true })
onBeforeUnmount(() => assistant.setPageContext(null))

const canTriage = computed(() => session.can('operator'))
const busy = ref<string | null>(null)
async function post(path: string, body: Record<string, unknown>, key: string): Promise<boolean> {
  if (!detail.value) return false
  busy.value = key
  try {
    const res = await api<FindingDetail>(`/api/findings/${detail.value.id}/${groupPath(path)}`, { method: 'POST', body })
    // F16 : le tri d'un groupe renvoie la liste des résultats triés ; le détail est relu.
    detail.value = groupPath(path) === path ? res : await api<FindingDetail>(`/api/findings/${detail.value.id}`)
    // « accepted » dépose une demande d'exception (F5, J15) : le statut ne change qu'à l'approbation.
    toast.add({ title: key === 'accepted' ? t('findings.requestSent') : t('findings.saved'), color: 'success' })
    void reloadAll()
    return true
  }
  catch (err) {
    toast.add(errorToast(err))
    return false
  }
  finally {
    busy.value = null
  }
}
// F16 : tri appliqué à tout le groupe de résultats recoupés (case du détail, cochée par défaut).
const applyToGroup = ref(true)
const groupPath = (path: string) => (path === 'status' && applyToGroup.value && (detail.value?.group?.members.length ?? 0) > 1 ? 'group-status' : path)
const setStatus = (status: 'new' | 'confirmed') => post('status', { status }, status)

// Modale de motif (faux positif) ou de motif + date de fin (demande d'acceptation, approuvée par un administrateur).
const reasonOpen = ref(false)
const reasonMode = ref<'false-positive' | 'accepted'>('false-positive')
const reasonForm = reactive({ reason: '', until: '' })
function isoDay(days: number) {
  const d = new Date()
  d.setUTCDate(d.getUTCDate() + days)
  return d.toISOString().slice(0, 10)
}
let reasonFor: string | null = null
function askReason(mode: 'false-positive' | 'accepted') {
  reasonFor = detail.value?.id ?? null
  reasonMode.value = mode
  reasonForm.reason = ''
  reasonForm.until = isoDay(90)
  reasonOpen.value = true
}
const reasonValid = computed(() => reasonForm.reason.trim().length >= 3
  && (reasonMode.value !== 'accepted' || (/^\d{4}-\d{2}-\d{2}$/.test(reasonForm.until) && reasonForm.until >= isoDay(0) && reasonForm.until <= isoDay(366))))
async function submitReason() {
  // Motif saisi pour un résultat : jamais envoyé à un autre.
  if (!detail.value || detail.value.id !== reasonFor) {
    reasonOpen.value = false
    return
  }
  const body: Record<string, unknown> = { status: reasonMode.value, reason: reasonForm.reason.trim() }
  if (reasonMode.value === 'accepted') body.until = reasonForm.until
  if (await post('status', body, reasonMode.value)) reasonOpen.value = false
}

const revokeOpen = ref(false)
async function confirmRevoked() {
  if (await post('secret', { state: 'revoked' }, 'revoked')) revokeOpen.value = false
}
const setSecret = (state: 'to-revoke' | 'false-positive') => post('secret', { state }, `secret-${state}`)
</script>

<template>
  <PageShell :title="t('findings.title')">
    <template #actions>
      <UButton
        to="/findings/exceptions"
        icon="i-lucide-shield-off"
        color="neutral"
        variant="ghost"
        :label="t('findings.exceptionsLink')"
      />
      <UButton
        to="/findings/rules"
        icon="i-lucide-list-filter"
        color="neutral"
        variant="ghost"
        :label="t('triage.rules.nav')"
      />
      <a
        v-if="aiEnabled"
        href="/findings/counter-review"
        data-testid="counter-review-link"
      >
        <UButton
          as="span"
          icon="i-lucide-swords"
          color="neutral"
          variant="ghost"
          :label="t('ai.counter.open')"
        />
      </a>
      <UButton
        to="/system/severities"
        icon="i-lucide-sliders-horizontal"
        color="neutral"
        variant="ghost"
        :label="t('findings.severitiesLink')"
      />
      <UButton
        icon="i-lucide-refresh-cw"
        color="neutral"
        variant="ghost"
        :loading="loading || reloading"
        :aria-label="t('findings.refresh')"
        @click="reloadAll"
      />
    </template>

    <UAlert
      v-if="totals.malicious"
      color="error"
      variant="solid"
      icon="i-lucide-skull"
      :title="t('findings.alerts.malicious', { count: totals.malicious })"
      :actions="[{ label: t('findings.alerts.show'), color: 'neutral', variant: 'outline', onClick: () => { resetFilters(); filters.status = 'all'; filters.malicious = true } }]"
    />
    <!-- 1.1.7 : rappel des secrets sur une ligne, sans aplat jaune. -->
    <div
      v-if="totals.secrets"
      class="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-warning/40 bg-warning/5 px-4 py-2.5 text-sm"
      role="status"
      data-testid="secrets-banner"
    >
      <UIcon
        name="i-lucide-key-round"
        class="size-4 shrink-0 text-warning"
        aria-hidden="true"
      />
      <span class="min-w-0 flex-1 text-default">{{ t('findings.alerts.secrets', { count: totals.secrets }) }}</span>
      <UButton
        size="sm"
        color="warning"
        variant="soft"
        :label="t('findings.alerts.show')"
        @click="() => { resetFilters(); filters.status = 'all'; filters.secret = true }"
      />
    </div>

    <FindingsSeveritySummary
      v-model="filters.severity"
      :counts="severityCounts"
      :state="summaryState"
    />

    <section
      v-if="summary.length > 1 && filters.project_id === 'all'"
      class="rounded-lg border border-default"
      data-testid="by-project"
    >
      <button
        type="button"
        class="flex w-full items-center justify-between gap-2 rounded-lg px-4 py-3 text-start text-sm font-semibold text-highlighted hover:bg-elevated/50 focus-visible:outline-2 focus-visible:outline-primary"
        :aria-expanded="byProjectOpen"
        aria-controls="findings-by-project"
        @click="byProjectOpen = !byProjectOpen"
      >
        <span>{{ t('findings.byProject.title') }} <span class="font-normal text-muted">({{ summary.length }})</span></span>
        <UIcon
          :name="byProjectOpen ? 'i-lucide-chevron-up' : 'i-lucide-chevron-down'"
          class="size-4 text-muted"
          aria-hidden="true"
        />
      </button>
      <ul
        v-show="byProjectOpen"
        id="findings-by-project"
        class="divide-y divide-default border-t border-default text-sm"
      >
        <li
          v-for="p in summary"
          :key="p.project_id"
          class="flex flex-wrap items-center justify-between gap-2 px-4 py-2"
        >
          <UButton
            variant="link"
            :label="p.project_name"
            :aria-label="`${t('findings.byProject.select')} : ${p.project_name}`"
            class="px-0"
            @click="filters.project_id = p.project_id"
          />
          <span class="flex flex-wrap items-center gap-3 tabular-nums">
            <UBadge
              v-if="p.malicious"
              color="error"
              variant="solid"
              size="sm"
              :label="`${t('findings.badges.malicious')} ${p.malicious}`"
            />
            <span
              v-for="s in (['critical', 'high', 'medium'] as const).filter(s => p[s] > 0)"
              :key="s"
              class="text-toned"
            >{{ t(`findings.severity.${s}`) }} <strong class="font-semibold text-highlighted">{{ p[s] }}</strong></span>
            <span class="text-muted">{{ t('findings.byProject.open') }} : {{ p.open }}</span>
          </span>
        </li>
      </ul>
    </section>

    <AiNlSearch
      target="findings"
      @apply="applyNl"
    />

    <!-- 1.1.7 : barre de filtres compacte, le reste dans « Plus de filtres ». -->
    <section
      class="space-y-3"
      :aria-label="t('findings.toolbar.label')"
    >
      <div class="flex flex-wrap items-center gap-2">
        <UInput
          v-model="filters.q"
          icon="i-lucide-search"
          size="lg"
          :placeholder="t('findings.filters.search')"
          :aria-label="t('findings.filters.search')"
          class="min-w-64 flex-1"
          data-testid="filter-q"
        />
        <USelect
          v-model="filters.project_id"
          :items="projectItems"
          size="lg"
          :aria-label="t('findings.filters.project')"
          class="w-full sm:w-52"
        />
        <USelect
          v-model="filters.severity"
          :items="severityItems"
          size="lg"
          :aria-label="t('findings.filters.severity')"
          class="w-[calc(50%-0.25rem)] sm:w-36"
        />
        <USelect
          v-model="filters.status"
          :items="statusItems"
          size="lg"
          :aria-label="t('findings.filters.status')"
          class="w-[calc(50%-0.25rem)] sm:w-48"
        />
        <UButton
          size="lg"
          color="neutral"
          :variant="moreOpen ? 'soft' : 'outline'"
          icon="i-lucide-sliders-horizontal"
          :aria-expanded="moreOpen"
          aria-controls="findings-more-filters"
          data-testid="more-filters"
          @click="moreOpen = !moreOpen"
        >
          {{ moreOpen ? t('findings.toolbar.less') : t('findings.toolbar.more') }}
          <UBadge
            v-if="advancedCount"
            size="sm"
            color="primary"
            variant="solid"
            :label="String(advancedCount)"
          />
        </UButton>
      </div>

      <div
        v-show="moreOpen"
        id="findings-more-filters"
        class="space-y-4 rounded-lg border border-default bg-elevated/30 p-4"
        data-testid="more-filters-panel"
      >
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <UFormField :label="t('findings.filters.category')">
            <USelect
              v-model="filters.category"
              :items="categoryItems"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('external.origin.label')">
            <USelect
              v-model="filters.origin"
              :items="originItems"
              class="w-full"
              data-testid="filter-origin"
            />
          </UFormField>
          <UFormField :label="t('findings.filters.tool')">
            <UInput
              v-model="filters.tool"
              class="w-full"
              :placeholder="t('findings.toolbar.toolPlaceholder')"
            />
          </UFormField>
        </div>
        <div class="flex flex-wrap items-center gap-x-6 gap-y-3">
          <UCheckbox
            v-model="filters.is_new"
            :label="t('findings.filters.onlyNew')"
          />
          <UCheckbox
            v-model="filters.secret"
            :label="t('findings.filters.onlySecrets')"
          />
          <UCheckbox
            v-model="filters.malicious"
            :label="t('findings.filters.onlyMalicious')"
          />
          <UCheckbox
            v-model="filters.mine"
            :label="t('triage.owners.mine')"
            data-testid="filter-mine"
          />
        </div>
        <div class="grid gap-3 sm:grid-cols-3">
          <UFormField :label="t('findings.validity.filter')">
            <USelect
              v-model="filters.validity"
              :items="[{ label: t('findings.validity.all'), value: 'all' }, ...VALIDITY_GROUPS.map(g => ({ label: t(`findings.validity.group.${g}`), value: g }))]"
              class="w-full"
              data-testid="filter-validity"
            />
          </UFormField>
          <UFormField :label="t('findings.scope.filter')">
            <USelect
              v-model="filters.scope"
              :items="[{ label: t('findings.scope.all'), value: 'all' }, ...SCOPE_FILTERS.map(g => ({ label: t(`findings.scope.name.${g}`), value: g }))]"
              class="w-full"
              data-testid="filter-scope"
            />
          </UFormField>
          <UFormField :label="t('findings.call.filter')">
            <USelect
              v-model="filters.call"
              :items="[{ label: t('findings.call.all'), value: 'all' }, ...CALL_STATES.map(g => ({ label: t(`findings.call.filterName.${g}`), value: g }))]"
              class="w-full"
              data-testid="filter-call"
            />
          </UFormField>
          <UFormField :label="t('findings.proof.filter')">
            <USelect
              v-model="filters.proof"
              :items="[{ label: t('findings.proof.all'), value: 'all' }, ...PROOF_FILTERS.map(g => ({ label: t(`findings.proof.filterName.${g}`), value: g }))]"
              class="w-full"
              data-testid="filter-proof"
            />
          </UFormField>
        </div>
        <USeparator />
        <FindingsIntelFilters
          v-model:epss-min="filters.epss_min"
          v-model:kev="filters.kev"
          v-model:grouped="filters.grouped"
          v-model:by-package="filters.by_package"
        />
      </div>

      <div
        v-if="chips.length"
        class="flex flex-wrap items-center gap-2"
        data-testid="active-filters"
      >
        <span class="text-sm text-muted">{{ t('findings.chips.label') }}</span>
        <span
          v-for="c in chips"
          :key="c.key"
          class="inline-flex items-center gap-1 rounded-full border border-default bg-elevated/50 py-0.5 ps-3 pe-1 text-sm text-default"
          :data-testid="c.key === 'owner' ? 'filter-owner' : `chip-${c.key}`"
        >
          {{ c.label }}
          <UButton
            size="xs"
            color="neutral"
            variant="ghost"
            icon="i-lucide-x"
            class="rounded-full"
            :aria-label="t('findings.chips.remove', { label: c.label })"
            @click="c.clear"
          />
        </span>
        <UButton
          size="sm"
          color="neutral"
          variant="link"
          :label="t('findings.filters.reset')"
          @click="resetFilters"
        />
      </div>
    </section>

    <section class="overflow-hidden rounded-lg border border-default bg-default">
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-default px-4 py-3">
        <p
          class="text-sm text-toned"
          aria-live="polite"
        >
          <strong class="font-semibold text-highlighted tabular-nums">{{ t('findings.total', { total }) }}</strong>
          <span class="hidden text-muted sm:inline"> · {{ t('findings.clickHint') }}</span>
          <!-- 1.1.26 : résultats de tests masqués (hors verdict) : compteur et affichage d'un clic. -->
          <template v-if="testsHidden > 0">
            <span class="text-muted"> · </span>
            <span
              class="text-muted tabular-nums"
              :title="t('findings.tests.help')"
              data-testid="tests-hidden"
            >{{ t('findings.tests.hidden', { count: testsHidden }) }}</span>
            <UButton
              size="xs"
              variant="link"
              color="neutral"
              :label="t('findings.tests.show')"
              data-testid="tests-show"
              @click="filters.tests = 'show'"
            />
            <UButton
              size="xs"
              variant="link"
              color="neutral"
              :label="t('findings.tests.only')"
              data-testid="tests-only"
              @click="filters.tests = 'only'"
            />
          </template>
          <!-- 1.4.9 : ce que « À corriger » masque, par raison ; un clic montre la raison choisie. -->
          <template v-if="maskedTotal > 0">
            <span class="text-muted"> · </span>
            <span
              class="text-muted tabular-nums"
              :title="t('findings.view.help.todo')"
              data-testid="masked"
            >{{ t('findings.view.masked', { count: maskedTotal }) }}</span>
            <UButton
              v-for="r in maskedList"
              :key="r"
              size="xs"
              variant="link"
              color="neutral"
              :label="`${t(`findings.view.${r}`)} (${masked[r]})`"
              :title="t(`findings.view.help.${r}`)"
              :data-testid="`masked-${r}`"
              @click="filters.status = r"
            />
            <UButton
              size="xs"
              variant="link"
              color="neutral"
              :label="t('findings.view.showAll')"
              data-testid="masked-all"
              @click="filters.status = 'all'"
            />
          </template>
        </p>
        <div class="flex flex-wrap items-center gap-3">
          <div class="flex items-center gap-2">
            <span class="text-sm text-muted">{{ t('findings.groups.label') }}</span>
            <UTabs
              v-model="groupBy"
              :items="groupByItems"
              :content="false"
              size="sm"
              color="neutral"
              variant="pill"
              data-testid="group-by"
            />
          </div>
          <!-- § 6.3 : export de la vue affichée (mêmes filtres, vue consolidée F16 comprise). -->
          <FindingsExportMenu
            v-if="total > 0 && groupBy === 'none'"
            size="sm"
            :query="query()"
          />
        </div>
      </div>

      <div
        v-if="groupBy !== 'none'"
        class="p-4"
      >
        <FindingsGroupView
          :by="groupBy"
          :query="groupQuery"
          @pick="pickGroup"
        />
      </div>
      <template v-else>
        <UTable
          :data="items"
          :columns="columns"
          :loading="loading"
          :meta="tableMeta"
          :ui="{
            th: 'py-2.5 text-xs font-medium text-muted bg-elevated/40',
            td: 'py-3.5 text-sm',
            tr: 'cursor-pointer transition-colors hover:bg-elevated/50 focus-within:bg-elevated/50',
          }"
          @select="onSelect"
        >
          <template #loading>
            <div
              class="space-y-3 px-4 py-6"
              data-testid="findings-loading"
            >
              <USkeleton
                v-for="n in 5"
                :key="n"
                class="h-10 w-full"
              />
            </div>
          </template>
          <template #empty>
            <div
              class="flex flex-col items-center gap-3 px-4 py-12 text-center"
              data-testid="findings-empty"
            >
              <span class="flex size-12 items-center justify-center rounded-full bg-elevated">
                <UIcon
                  :name="chips.length || advancedCount ? 'i-lucide-search-x' : 'i-lucide-shield-check'"
                  class="size-6 text-muted"
                  aria-hidden="true"
                />
              </span>
              <p class="text-base font-medium text-highlighted">
                {{ t('findings.empty.title') }}
              </p>
              <p class="max-w-md text-sm text-muted">
                {{ chips.length || advancedCount ? t('findings.empty.filtered') : t('findings.empty.clean') }}
              </p>
              <UButton
                v-if="chips.length || advancedCount"
                color="neutral"
                variant="outline"
                icon="i-lucide-x"
                :label="t('findings.filters.reset')"
                @click="resetFilters"
              />
            </div>
          </template>
        </UTable>
        <div
          v-if="total > PAGE"
          class="flex justify-end border-t border-default px-4 py-3"
        >
          <UPagination
            v-model:page="page"
            :total="total"
            :items-per-page="PAGE"
          />
        </div>
      </template>
    </section>

    <USlideover
      v-model:open="detailOpen"
      :title="t('findings.detail.title')"
      side="right"
      :ui="{ content: 'max-w-2xl' }"
    >
      <template #actions>
        <div
          v-if="detail"
          class="flex items-center gap-1"
          data-testid="finding-nav"
        >
          <span
            class="px-1 text-xs text-muted tabular-nums"
            :title="detailIndex >= 0 ? t('findings.nav.keys') : undefined"
            aria-live="polite"
            data-testid="finding-position"
          >{{ detailIndex >= 0 ? t('findings.nav.position', { index: (page - 1) * PAGE + detailIndex + 1, total }) : t('findings.nav.outside') }}</span>
          <UButton
            icon="i-lucide-chevron-up"
            color="neutral"
            variant="ghost"
            size="sm"
            :disabled="detailIndex <= 0"
            :aria-label="t('findings.nav.previous')"
            :title="`${t('findings.nav.previous')} (K)`"
            data-testid="finding-prev"
            @click="step(-1)"
          />
          <UButton
            icon="i-lucide-chevron-down"
            color="neutral"
            variant="ghost"
            size="sm"
            :disabled="detailIndex < 0 || detailIndex >= items.length - 1"
            :aria-label="t('findings.nav.next')"
            :title="`${t('findings.nav.next')} (J)`"
            data-testid="finding-next"
            @click="step(1)"
          />
          <UButton
            icon="i-lucide-link"
            color="neutral"
            variant="ghost"
            size="sm"
            :aria-label="t('findings.nav.copyLink')"
            :title="t('findings.nav.copyLink')"
            data-testid="finding-copy-link"
            @click="copyLink"
          />
        </div>
      </template>
      <template #body>
        <div
          v-if="detailLoading && !detail"
          class="flex justify-center py-8"
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="size-6 animate-spin"
          />
        </div>
        <div
          v-else-if="detail"
          class="relative space-y-4 text-sm transition-opacity"
          :class="detailLoading ? 'opacity-60' : ''"
          :aria-busy="detailLoading"
          data-testid="finding-detail"
        >
          <UProgress
            v-if="detailLoading"
            animation="carousel"
            size="2xs"
            class="absolute inset-x-0 -top-3"
            data-testid="finding-loading"
          />
          <div class="flex flex-wrap items-center gap-2">
            <FindingsSeverityBadge :severity="detail.severity" />
            <UBadge
              :color="statusColor(detail.status)"
              variant="subtle"
              :label="t(`findings.status.${detail.status}`)"
            />
            <UBadge
              v-if="detail.is_new"
              color="info"
              variant="subtle"
              :label="t('findings.badges.new')"
            />
            <UBadge
              v-if="shownReason(detail.mask_reason)"
              color="neutral"
              variant="outline"
              :label="t(`findings.view.${detail.mask_reason}`)"
              :title="t(`findings.view.help.${detail.mask_reason}`)"
              data-testid="detail-mask-reason"
            />
          </div>
          <h3 class="text-base font-semibold break-words">
            {{ detail.title }}
          </h3>
          <p
            v-if="detail.not_applicable && te(`findings.view.why.${detail.not_applicable}`)"
            class="-mt-2 text-sm text-muted"
            data-testid="detail-not-applicable"
          >
            {{ t(`findings.view.why.${detail.not_applicable}`) }}
            <a
              v-if="detail.not_applicable === 'project-sanitizer'"
              :href="`/findings/protections?project_id=${detail.project_id}`"
              class="text-primary underline"
            >{{ t('protections.title') }}</a>
          </p>
          <p class="-mt-2 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
            <span class="inline-flex items-center gap-1"><UIcon
              name="i-lucide-folder-git-2"
              class="size-3.5"
            />{{ detail.project_name }}</span>
            <span
              v-if="detail.path || detail.package"
              class="inline-flex min-w-0 items-center gap-1 font-mono break-all"
            ><UIcon
              :name="detail.package ? 'i-lucide-package' : 'i-lucide-file-code'"
              class="size-3.5 shrink-0"
            />{{ detail.package ? `${detail.package.name}@${detail.package.version ?? '?'}` : `${detail.path}${detail.start_line ? `:${detail.start_line}` : ''}` }}</span>
          </p>
          <FindingsKeyFacts
            :finding-id="detail.id"
            :category="detail.category"
            :package="detail.package"
            :vuln-ids="detail.vuln_ids"
            :secret-type="detail.secret_type"
            :secret-state="detail.secret_state"
            :epss="detail.epss"
            :kev="detail.kev"
            :call="detail.vulnerable_call"
            @jump="jump"
          />
          <p
            v-if="reliabilityText"
            class="flex items-start gap-2 text-sm text-muted"
            data-testid="detail-reliability"
          >
            <UIcon
              name="i-lucide-target"
              class="mt-0.5 size-4 shrink-0"
            />
            <span>{{ reliabilityText }} <a
              href="/findings/reliability"
              class="text-primary underline"
            >{{ t('reliability.finding.link') }}</a></span>
          </p>
          <FindingsFixPrompt
            v-if="['new', 'confirmed'].includes(detail.status)"
            :key="detail.id"
            :url="`/api/findings/${detail.id}/fix-prompt`"
          />
          <FindingsCorrelationGroup
            v-model:apply-to-group="applyToGroup"
            :finding-id="detail.id"
            :epss="detail.epss"
            :epss-percentile="detail.epss_percentile"
            :kev="detail.kev"
            :kev-added="detail.kev_added"
            :vulnerability="detail.vuln_ids.length > 0"
            :group="detail.group"
            @open="openDetail"
          />

          <UAlert
            v-if="detail.malicious"
            color="error"
            variant="solid"
            icon="i-lucide-skull"
            :title="t('findings.detail.maliciousHelp')"
          />
          <UAlert
            v-if="detail.accepted_expired"
            color="warning"
            variant="subtle"
            :title="t('findings.detail.acceptedExpired')"
          />

          <dl class="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <dt class="text-muted">
                {{ t('findings.columns.project') }}
              </dt>
              <dd>{{ detail.project_name }}</dd>
            </div>
            <div>
              <dt class="text-muted">
                {{ t('findings.detail.tool') }} · {{ t('findings.detail.rule') }}
              </dt>
              <dd class="font-mono text-xs break-all">
                {{ detail.tool }} · {{ detail.rule_id }}
                <FindingsExternalBadge
                  :origin="detail.origin"
                  :source="detail.external_source"
                />
                <FindingsAiOriginBadge :origin="detail.origin" />
              </dd>
            </div>
            <div>
              <dt class="text-muted">
                {{ t('findings.detail.category') }}
              </dt>
              <dd>{{ categoryLabel(detail.category) }}</dd>
            </div>
            <div>
              <dt class="text-muted">
                {{ t('findings.detail.nativeSeverity') }}
              </dt>
              <dd class="font-mono text-xs">
                {{ detail.native_severity ?? '—' }}
              </dd>
            </div>
            <div v-if="detail.path">
              <dt class="text-muted">
                {{ t('findings.detail.location') }}
              </dt>
              <dd class="font-mono text-xs break-all">
                {{ detail.path }}<span v-if="detail.start_line">:{{ detail.start_line }}<span v-if="detail.end_line && detail.end_line !== detail.start_line">-{{ detail.end_line }}</span></span>
              </dd>
            </div>
            <div
              v-if="detail.package"
              id="finding-package"
              class="scroll-mt-4 rounded transition-shadow"
            >
              <dt class="text-muted">
                {{ t('findings.detail.package') }}
              </dt>
              <dd class="font-mono text-xs break-all">
                {{ detail.package.ecosystem ? `${detail.package.ecosystem} · ` : '' }}{{ detail.package.name }}@{{ detail.package.version ?? '?' }}
                <span class="block text-muted">{{ detail.package.fixed.length ? t('findings.detail.fixedIn', { versions: detail.package.fixed.join(', ') }) : t('findings.detail.noFix') }}</span>
              </dd>
            </div>
            <div v-if="detail.package || detail.scope">
              <dt class="text-muted">
                {{ t('findings.scope.filter') }}
              </dt>
              <dd>
                <FindingsScope :scope="detail.scope" />
              </dd>
            </div>
            <div
              v-if="detail.package && detail.vuln_ids.length && !detail.malicious && ['sca', 'sbom'].includes(detail.category)"
              id="finding-call"
              class="sm:col-span-2"
            >
              <dt class="text-muted">
                {{ t('findings.call.filter') }}
              </dt>
              <dd>
                <FindingsVulnerableCall :call="detail.vulnerable_call" />
              </dd>
            </div>
            <div v-if="detail.vuln_ids.length">
              <dt class="text-muted">
                {{ t('findings.detail.advisories') }}
              </dt>
              <dd class="font-mono text-xs">
                {{ detail.vuln_ids.join(', ') }}
              </dd>
            </div>
            <div v-if="detail.cwe.length">
              <dt class="text-muted">
                {{ t('findings.detail.cwe') }}
              </dt>
              <dd class="font-mono text-xs">
                {{ detail.cwe.join(', ') }}
              </dd>
            </div>
            <div>
              <dt class="text-muted">
                {{ t('findings.detail.firstSeen') }}
              </dt>
              <dd>{{ fmt.date(detail.first_seen_at) }}</dd>
            </div>
            <div v-if="detail.first_commit || detail.last_commit">
              <dt class="text-muted">
                {{ t('findings.detail.commits') }}
              </dt>
              <dd class="font-mono text-xs">
                {{ detail.first_commit?.slice(0, 12) ?? '—' }} → {{ detail.last_commit?.slice(0, 12) ?? '—' }}
              </dd>
            </div>
          </dl>

          <CriticalAttackPaths
            v-if="['sast', 'sca', 'sbom', 'secrets', 'ci'].includes(detail.category)"
            :finding-id="detail.id"
          />

          <FindingsDependencyPath
            v-if="detail.package && !detail.secret_type"
            :finding-id="detail.id"
            :project-name="detail.project_name"
          />
          <FindingsAdvisoryHistory
            v-if="detail.package && !detail.secret_type"
            :finding-id="detail.id"
          />
          <FindingsThreatPanel
            v-if="detail.vuln_ids.length > 0 && !detail.secret_type"
            :finding-id="detail.id"
          />

          <div v-if="detail.message">
            <p class="text-muted">
              {{ t('findings.detail.message') }}
            </p>
            <p class="mt-1 whitespace-pre-wrap break-words">
              {{ detail.message }}
            </p>
          </div>
          <div v-if="detail.snippet">
            <p class="text-muted">
              {{ t('findings.detail.snippet') }}
            </p>
            <pre class="mt-1 max-h-64 overflow-auto rounded bg-muted p-3 font-mono text-xs">{{ detail.snippet }}</pre>
          </div>

          <FindingsDataFlow
            v-if="detail.data_flow?.length"
            :steps="detail.data_flow"
          />

          <FindingsAiFindingPanel
            :finding-id="detail.id"
            :origin="detail.origin"
            @confirmed="reloadAll"
          />

          <!-- 1.6.14 (Q10) : même faille vue des deux côtés. -->
          <FindingsProofs
            :proofs="detail.proofs"
            :finding-id="detail.id"
          />

          <!-- 1.6.10 (Q3) : le défaut confirmé existe-t-il ailleurs ? -->
          <FindingsVariants
            v-if="detail.status === 'confirmed' && !detail.secret_type && !detail.package"
            :finding-id="detail.id"
          />

          <FindingsFindingAi
            :finding-id="detail.id"
            :project-id="detail.project_id"
            :status="detail.status"
            :title="detail.title"
            :secret="!!detail.secret_type"
            :category="detail.category"
            @triaged="reloadAll"
            @open="openDetail"
          />

          <TicketsFindingTicket
            :finding-id="detail.id"
            :status="detail.status"
          />

          <UCard
            v-if="detail.secret_type"
            id="finding-secret"
            class="scroll-mt-4 transition-shadow"
          >
            <template #header>
              <h4 class="font-semibold">
                {{ t('findings.detail.secretTitle') }} · <span class="font-mono text-xs">{{ detail.secret_type }}</span>
              </h4>
            </template>
            <div class="space-y-3">
              <UBadge
                :color="detail.secret_state === 'to-revoke' ? 'warning' : 'neutral'"
                variant="subtle"
                :label="t(`findings.secretState.${detail.secret_state ?? 'to-revoke'}`)"
              />
              <UAlert
                v-if="detail.historical"
                color="info"
                variant="subtle"
                icon="i-lucide-history"
                :title="detail.origin_commit ? t('findings.detail.secretHistoryAt', { commit: detail.origin_commit.slice(0, 12) }) : t('findings.detail.secretHistory')"
              />
              <UAlert
                v-if="detail.revoke_pending_days !== null"
                color="warning"
                variant="subtle"
                icon="i-lucide-bell-ring"
                :title="t('findings.detail.secretPending', { days: detail.revoke_pending_days })"
              />
              <p
                v-if="detail.secret_state_by && detail.secret_state !== 'to-revoke'"
                class="text-muted"
              >
                {{ t('findings.detail.secretBy', { state: t(`findings.secretState.${detail.secret_state}`), user: detail.secret_state_by, date: fmt.date(detail.secret_state_at) }) }}
              </p>
              <p class="text-xs text-muted">
                {{ t('findings.detail.secretHelp') }}
              </p>
              <FindingsSecretValidity :validity="detail.secret_validity" />
              <AiSecretClass :finding-id="detail.id" />
              <div
                v-if="canTriage"
                class="flex flex-wrap gap-2"
              >
                <UButton
                  v-if="detail.secret_state !== 'revoked'"
                  icon="i-lucide-shield-check"
                  :label="t('findings.actions.revoked')"
                  :loading="busy === 'revoked'"
                  @click="revokeOpen = true"
                />
                <UButton
                  v-if="detail.secret_state !== 'false-positive'"
                  color="neutral"
                  variant="outline"
                  :label="t('findings.actions.secretFalsePositive')"
                  :loading="busy === 'secret-false-positive'"
                  @click="setSecret('false-positive')"
                />
                <UButton
                  v-if="detail.secret_state !== 'to-revoke'"
                  color="neutral"
                  variant="ghost"
                  :label="t('findings.actions.secretReopen')"
                  :loading="busy === 'secret-to-revoke'"
                  @click="setSecret('to-revoke')"
                />
              </div>
            </div>
          </UCard>

          <div>
            <p class="text-muted">
              {{ t('findings.detail.triage') }}
            </p>
            <p v-if="detail.status_by">
              {{ t(`findings.status.${detail.status}`) }} {{ t('findings.detail.statusBy', { user: detail.status_by, date: fmt.date(detail.status_at) }) }}
              <span v-if="detail.status_until"> · {{ t('findings.detail.until', { date: detail.status_until }) }}</span>
            </p>
            <p
              v-if="detail.status_reason"
              class="whitespace-pre-wrap break-words"
            >
              {{ t('findings.detail.reason') }} : {{ detail.status_reason }}
            </p>
            <p
              v-if="detail.triage_rule_id"
              class="text-xs text-muted"
              data-testid="detail-triage-rule"
            >
              <NuxtLink
                :to="`/findings/rules?rule=${detail.triage_rule_id}`"
                class="underline"
              >
                {{ t('triage.rules.appliedBy') }}
              </NuxtLink>
            </p>
            <p
              v-if="detail.owners?.length"
              class="flex flex-wrap items-center gap-1"
              data-testid="detail-owners"
            >
              <span class="text-muted">{{ t('triage.owners.label') }} :</span>
              <UButton
                v-for="o in detail.owners"
                :key="o"
                size="xs"
                color="neutral"
                variant="subtle"
                :label="o"
                @click="filters.owner = o"
              />
            </p>
            <div
              v-if="canTriage && detail.status !== 'fixed'"
              class="mt-2 flex flex-wrap gap-2"
            >
              <UButton
                v-if="detail.status !== 'confirmed'"
                color="error"
                variant="outline"
                :label="t('findings.actions.confirm')"
                :loading="busy === 'confirmed'"
                @click="setStatus('confirmed')"
              />
              <UButton
                v-if="!detail.malicious && detail.status !== 'false-positive'"
                color="neutral"
                variant="outline"
                :label="t('findings.actions.falsePositive')"
                @click="askReason('false-positive')"
              />
              <UButton
                v-if="!detail.malicious && detail.status !== 'accepted'"
                color="neutral"
                variant="outline"
                :label="t('findings.actions.accept')"
                @click="askReason('accepted')"
              />
              <UButton
                v-if="detail.status !== 'new'"
                color="neutral"
                variant="ghost"
                :label="t('findings.actions.reopen')"
                :loading="busy === 'new'"
                @click="setStatus('new')"
              />
              <UButton
                v-if="!detail.malicious"
                color="neutral"
                variant="ghost"
                icon="i-lucide-shield-off"
                :to="`/projects/${detail.project_id}/exceptions/new?finding=${detail.id}`"
                :label="t('findings.actions.createException')"
              />
            </div>
          </div>

          <div v-if="detail.scans.length">
            <p class="text-muted">
              {{ t('findings.detail.scans') }}
            </p>
            <ul class="mt-1 space-y-1">
              <li
                v-for="s in detail.scans"
                :key="s.id"
                class="flex items-center gap-2"
              >
                <ULink
                  :to="`/scans/${s.id}`"
                  class="font-mono text-xs"
                >
                  {{ t('findings.detail.scanLine', { number: s.number, ref: s.ref }) }}
                </ULink>
                <span class="text-xs text-muted">{{ fmt.date(s.queued_at) }}</span>
                <UBadge
                  v-if="s.is_new"
                  size="sm"
                  color="info"
                  variant="subtle"
                  :label="t('findings.detail.newInScan')"
                />
              </li>
            </ul>
          </div>
          <p class="font-mono text-[10px] text-muted break-all">
            {{ t('findings.detail.fingerprint') }} : {{ detail.fingerprint }}
          </p>
        </div>
      </template>
    </USlideover>

    <UModal
      v-model:open="reasonOpen"
      :title="reasonMode === 'accepted' ? t('findings.modal.acceptTitle') : t('findings.modal.falsePositiveTitle')"
      :dismissible="!busy"
    >
      <template #body>
        <div class="space-y-4">
          <p
            v-if="reasonMode === 'accepted'"
            class="text-sm text-muted"
          >
            {{ t('findings.modal.acceptHelp') }}
          </p>
          <UFormField :label="t('findings.modal.reason')">
            <UTextarea
              v-model="reasonForm.reason"
              :maxlength="2000"
              class="w-full"
              data-testid="reason"
            />
          </UFormField>
          <UFormField
            v-if="reasonMode === 'accepted'"
            :label="t('findings.modal.until')"
          >
            <UInput
              v-model="reasonForm.until"
              type="date"
              data-testid="until"
            />
          </UFormField>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            color="neutral"
            variant="ghost"
            :disabled="!!busy"
            :label="t('common.cancel')"
            @click="reasonOpen = false"
          />
          <UButton
            :loading="!!busy"
            :disabled="!reasonValid"
            :label="t('common.confirm')"
            @click="submitReason"
          />
        </div>
      </template>
    </UModal>

    <ConfirmModal
      v-model:open="revokeOpen"
      :title="t('findings.modal.revokedTitle')"
      :body="t('findings.modal.revokedBody')"
      :loading="busy === 'revoked'"
      @confirm="confirmRevoked"
    />
  </PageShell>
</template>
