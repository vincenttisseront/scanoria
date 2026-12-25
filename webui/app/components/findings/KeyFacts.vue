<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Fiche d'un résultat, en tête du panneau latéral : trois repères lisibles
d'un coup d'œil, chacun renvoyant à sa section détaillée plus bas.
- Correctif suggéré : version corrigée d'une dépendance (donnée de l'outil),
  révocation d'un secret (F7), ou état du correctif proposé et vérifié (I4).
- Atteignabilité pour une vulnérabilité de dépendance : appel de la fonction
  vulnérable relevé dans le code (Q5), sinon avis de l'IA (I11), sinon
  « non évaluée ». Elle ne lève jamais un blocage.
- Exploitation : drapeau KEV et probabilité EPSS (H3).
Lecture seule : rien n'est demandé ni changé depuis ces repères.
-->

<script setup lang="ts">
import type { VulnerableCall } from '#shared/vulnerable-call'

interface Pkg { ecosystem: string | null, name: string, version: string | null, fixed: string[] }
const props = defineProps<{
  findingId: string
  category: string
  package: Pkg | null
  vulnIds: string[]
  secretType: string | null
  secretState: string | null
  epss?: number | null
  kev?: boolean
  call?: VulnerableCall | null
}>()
const emit = defineEmits<{ jump: [section: 'fix' | 'reach' | 'secret' | 'package' | 'call'] }>()

const { t, locale } = useI18n()
const { api } = useApi()

type Tone = 'success' | 'warning' | 'error' | 'neutral' | 'info'
interface Fact { key: string, label: string, value: string, hint?: string, tone: Tone, icon: string, section?: 'fix' | 'reach' | 'secret' | 'package' | 'call' }

// I4 : catégories qui reçoivent un correctif (les dépendances passent par Renovate, H8).
const FIX_CATEGORIES = ['sast', 'iac', 'ci', 'lint', 'container']
const isDependency = computed(() => !!props.package && props.vulnIds.length > 0)
const fixable = computed(() => !props.secretType && FIX_CATEGORIES.includes(props.category))

interface FixView { remediation: { state: string, pr_number: number | null } | null, task: { status: string } | null }
interface ReachOut { enabled: boolean, opt_out: boolean, task: { status: string, output: Record<string, unknown> | null, model?: string | null } | null }
const fix = ref<FixView | null>(null)
const reach = ref<ReachOut | null>(null)

let seq = 0
watch(() => props.findingId, async (id) => {
  const mine = ++seq
  fix.value = null
  reach.value = null
  const [f, r] = await Promise.allSettled([
    fixable.value ? api<FixView>(`/api/findings/${encodeURIComponent(id)}/fix`) : Promise.resolve(null),
    isDependency.value ? api<ReachOut>('/api/ai/output', { query: { kind: 'assess-reachability', subject_id: id, locale: locale.value } }) : Promise.resolve(null),
  ])
  if (mine !== seq) return
  fix.value = f.status === 'fulfilled' ? f.value : null
  reach.value = r.status === 'fulfilled' ? r.value : null
}, { immediate: true })

const fixFact = computed<Fact>(() => {
  const base = { key: 'fix', label: t('findings.facts.fix'), icon: 'i-lucide-wrench' }
  const p = props.package
  if (props.secretType) {
    const done = props.secretState === 'revoked' || props.secretState === 'false-positive'
    return { ...base, value: done ? t(`findings.secretState.${props.secretState}`) : t('findings.facts.revoke'), hint: done ? undefined : t('findings.facts.revokeHint'), tone: done ? 'success' : 'warning', icon: 'i-lucide-key-round', section: 'secret' }
  }
  if (p) {
    // Plusieurs versions corrigées (branches maintenues) : la première, les autres en rappel.
    if (p.fixed.length) {
      const hint = [p.version ? t('findings.facts.installed', { version: p.version }) : null, p.fixed.length > 1 ? t('findings.facts.alsoFixed', { versions: p.fixed.slice(1).join(', ') }) : null].filter(Boolean).join(' · ')
      return { ...base, value: t('findings.facts.upgrade', { name: p.name, version: p.fixed[0] }), hint: hint || undefined, tone: 'info', section: 'package' }
    }
    if (props.vulnIds.length) return { ...base, value: t('findings.facts.noFix'), hint: t('findings.facts.noFixHint'), tone: 'warning', section: 'package' }
  }
  if (fixable.value) {
    const rem = fix.value?.remediation
    if (rem?.state === 'open' && rem.pr_number) return { ...base, value: t('findings.facts.fixPr', { number: rem.pr_number }), tone: 'success', section: 'fix' }
    if (rem && ['verified', 'merged'].includes(rem.state)) return { ...base, value: t(`findings.facts.fixState.${rem.state}`), tone: 'success', section: 'fix' }
    if ((rem && ['proposed', 'verifying'].includes(rem.state)) || ['queued', 'running'].includes(fix.value?.task?.status ?? '')) return { ...base, value: t('findings.facts.fixState.verifying'), tone: 'info', section: 'fix' }
    if (rem && ['rejected', 'error'].includes(rem.state)) return { ...base, value: t('findings.facts.fixState.rejected'), tone: 'neutral', section: 'fix' }
  }
  return { ...base, value: t('findings.facts.seeTool'), tone: 'neutral' }
})

// Avis de l'IA, jamais un verdict : tons atténués (à vérifier, peu probable, indéterminé).
const REACH_TONE: Record<string, Tone> = { probable: 'warning', improbable: 'success', indeterminate: 'neutral' }
const reachFact = computed<Fact | null>(() => {
  if (!isDependency.value) return null
  const base = { key: 'reach', label: t('ai.reach.title'), icon: 'i-lucide-route' }
  const c = props.call
  // Un appel relevé est un fait : il passe avant l'avis de l'IA.
  if (c?.state === 'called' && !c.tests_only) {
    const at = c.locations[0]
    return { ...base, value: t(`findings.call.title.${c.note === 'package' ? 'package' : 'called'}`), hint: at ? `${at.path}:${at.line}` : undefined, tone: 'error', section: 'call' }
  }
  const r = reach.value
  if (!r) return { ...base, value: t('findings.facts.reachUnknown'), tone: 'neutral' }
  if (!r.enabled || r.opt_out) return { ...base, value: t('findings.facts.reachUnknown'), hint: t(r.opt_out ? 'findings.facts.reachOptOut' : 'findings.facts.reachNoAi'), tone: 'neutral' }
  const task = r.task
  if (task?.status === 'done' && task.output) {
    const v = String(task.output.reachability)
    return { ...base, value: t(`ai.reach.verdicts.${REACH_TONE[v] ? v : 'indeterminate'}`), hint: task.model ? t('findings.facts.reachAiModel', { model: task.model }) : t('findings.facts.reachAi'), tone: REACH_TONE[v] ?? 'neutral', section: 'reach' }
  }
  if (task && ['queued', 'running'].includes(task.status)) return { ...base, value: t('findings.facts.reachPending'), tone: 'info', section: 'reach' }
  return { ...base, value: t('findings.facts.reachUnknown'), hint: t('findings.facts.reachLater'), tone: 'neutral' }
})

const exploitFact = computed<Fact>(() => {
  const base = { key: 'exploit', label: t('findings.facts.exploit'), icon: 'i-lucide-flame' }
  if (props.kev) return { ...base, value: t('findings.facts.kev'), hint: props.epss != null ? t('findings.facts.epss', { pct: fmtPct(props.epss) }) : undefined, tone: 'error' }
  if (props.epss != null) return { ...base, value: t('findings.facts.epss', { pct: fmtPct(props.epss) }), tone: props.epss >= 0.1 ? 'warning' : 'neutral' }
  return { ...base, value: props.vulnIds.length ? t('findings.facts.noSignal') : t('findings.facts.notApplicable'), tone: 'neutral' }
})
function fmtPct(v: number): string {
  return `${new Intl.NumberFormat(locale.value, { maximumFractionDigits: v < 0.01 ? 2 : 1 }).format(v * 100)}\u202F%`
}

const facts = computed(() => [fixFact.value, reachFact.value, exploitFact.value].filter((f): f is Fact => !!f))
const TONE_CLASS: Record<Tone, string> = {
  success: 'border-success/30 bg-success/5 [&_[data-icon]]:text-success',
  warning: 'border-warning/30 bg-warning/5 [&_[data-icon]]:text-warning',
  error: 'border-error/30 bg-error/5 [&_[data-icon]]:text-error',
  info: 'border-info/30 bg-info/5 [&_[data-icon]]:text-info',
  neutral: 'border-default bg-elevated/30 [&_[data-icon]]:text-muted',
}
</script>

<template>
  <div
    class="grid gap-2"
    :class="facts.length === 3 ? 'sm:grid-cols-3' : 'sm:grid-cols-2'"
    data-testid="finding-facts"
  >
    <component
      :is="f.section ? 'button' : 'div'"
      v-for="f in facts"
      :key="f.key"
      :type="f.section ? 'button' : undefined"
      class="flex min-w-0 flex-col gap-1 rounded-md border p-3 text-start"
      :class="[TONE_CLASS[f.tone], f.section ? 'cursor-pointer transition-colors hover:bg-elevated/60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary' : '']"
      :data-fact="f.key"
      :data-tone="f.tone"
      @click="f.section && emit('jump', f.section)"
    >
      <span class="flex items-center gap-1.5 text-xs font-medium text-muted">
        <UIcon
          :name="f.icon"
          class="size-3.5 shrink-0"
          data-icon
        />
        {{ f.label }}
      </span>
      <span class="text-sm font-semibold leading-snug break-words text-highlighted">{{ f.value }}</span>
      <span
        v-if="f.hint"
        class="text-xs break-words text-muted"
      >{{ f.hint }}</span>
    </component>
  </div>
</template>
