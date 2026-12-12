<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

H3 (0.5) : badge « KEV » (vulnérabilité exploitée activement, catalogue de la
CISA) et probabilité d'exploitation EPSS (pourcentage et percentile) d'un
résultat. Rien pour un résultat sans CVE connue des bases.
P1 (1.2) : badge « Chemin critique » pour un résultat en zone (score ≥ 2).
W7 et W14 (1.3.1) : maturité d'exploitation (exploitée hors KEV, exploit
outillé, preuve de concept) et indice de menace (0–100).
-->

<script setup lang="ts">
const props = defineProps<{
  epss: number | null | undefined
  epssPercentile: number | null | undefined
  kev: boolean | null | undefined
  kevAdded?: string | null
  criticality?: number | null
  criticalZones?: string[]
  maturity?: number | null
  exploited?: boolean | null
  threat?: number | null
}>()
const { t, locale } = useI18n()

function percent(v: number): string {
  const pct = v * 100
  return new Intl.NumberFormat(locale.value, { maximumFractionDigits: pct < 1 ? 2 : 1 }).format(pct) + ' %'
}
const epssText = computed(() => (typeof props.epss === 'number'
  ? t('intel.epssValue', { pct: percent(props.epss), percentile: typeof props.epssPercentile === 'number' ? percent(props.epssPercentile) : t('intel.none') })
  : null))
const epssColor = computed(() => (typeof props.epss !== 'number' ? 'neutral' : props.epss >= 0.1 ? 'error' : props.epss >= 0.01 ? 'warning' : 'neutral'))
const critical = computed(() => typeof props.criticality === 'number' && props.criticality >= 2)
const criticalTitle = computed(() => (props.criticalZones ?? []).map(z => t(`critical.zone.${z}`)).join(', '))
// Exploitée sans être au KEV : EUVD ou SSVC « active » (W4, W2).
const exploitedOnly = computed(() => !props.kev && props.exploited === true)
const maturityLevel = computed(() => (typeof props.maturity === 'number' && props.maturity >= 1 && props.maturity <= 2 ? props.maturity : null))
// Indice nul : aucun badge (la fiche « menace réelle » détaille).
const threatText = computed(() => (typeof props.threat === 'number' && props.threat > 0 ? t('intel.threat', { n: props.threat }) : null))
const threatColor = computed(() => (typeof props.threat !== 'number' ? 'neutral' : props.threat >= 60 ? 'error' : props.threat >= 30 ? 'warning' : 'neutral'))
const kevTitle = computed(() => (props.kevAdded ? t('intel.kevHelp', { date: props.kevAdded }) : t('intel.kevHelpNoDate')))
</script>

<template>
  <div
    v-if="kev || exploitedOnly || maturityLevel || threatText || epssText || critical"
    class="flex flex-wrap items-center gap-1"
    data-testid="intel-badges"
  >
    <UBadge
      v-if="kev"
      color="error"
      variant="solid"
      icon="i-lucide-flame"
      :label="t('intel.kev')"
      :title="kevTitle"
      data-testid="kev-badge"
    />
    <UBadge
      v-if="exploitedOnly"
      color="error"
      variant="solid"
      icon="i-lucide-flame"
      :label="t('intel.exploited')"
      :title="t('intel.exploitedHelp')"
      data-testid="exploited-badge"
    />
    <UBadge
      v-if="maturityLevel"
      :color="maturityLevel === 2 ? 'warning' : 'neutral'"
      variant="subtle"
      icon="i-lucide-swords"
      :label="t(`intel.maturity.${maturityLevel}`)"
      :title="t(`intel.maturityHelp.${maturityLevel}`)"
      data-testid="maturity-badge"
    />
    <UBadge
      v-if="threatText"
      :color="threatColor"
      variant="outline"
      icon="i-lucide-gauge"
      :label="threatText"
      :title="t('intel.threatHelp')"
      data-testid="threat-badge"
    />
    <UBadge
      v-if="critical"
      color="warning"
      variant="subtle"
      icon="i-lucide-route"
      :label="t('critical.badge')"
      :title="criticalTitle"
      data-testid="critical-badge"
    />
    <UBadge
      v-if="epssText"
      :color="epssColor"
      variant="outline"
      :label="epssText"
      :title="t('intel.epssHelp')"
      data-testid="epss-badge"
    />
  </div>
  <span
    v-else
    class="text-muted"
  >{{ t('intel.none') }}</span>
</template>
