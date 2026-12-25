<script setup lang="ts">
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.14 (Q10) : preuve croisée. Pastille de la liste, ou liens de la fiche :
// constats en ligne d'un défaut du code, ou défauts du code derrière un constat.
import type { Proof, ProofLevel } from '#shared/proofs'

const props = defineProps<{ level?: ProofLevel | null, proofs?: Proof[], findingId?: string }>()
const { t } = useI18n()
const place = (s: { path: string | null, start_line: number | null, title: string }) => (s.path ? `${s.path}${s.start_line ? `:${s.start_line}` : ''}` : s.title)
const rows = computed(() => (props.proofs ?? []).map((p) => {
  const fromCode = p.code.id === props.findingId
  const e = p.online.endpoint
  return {
    key: `${p.code.id}:${p.online.id}`,
    level: p.level,
    to: `/findings?finding=${fromCode ? p.online.id : p.code.id}`,
    label: fromCode ? p.online.title : place(p.code),
    where: [e ? `${e.method ?? ''} ${e.path}`.trim() : null, e?.param ? t('findings.proof.param', { name: e.param }) : null, p.online.application?.name, p.online.tool].filter(Boolean).join(' · '),
    why: t(`findings.proof.basis.${p.basis}`),
  }
}))
</script>

<template>
  <UBadge
    v-if="level"
    :color="level === 'proven' ? 'error' : 'neutral'"
    variant="soft"
    size="sm"
    icon="i-lucide-link-2"
    :label="t(`findings.proof.level.${level}`)"
    :title="t(`findings.proof.levelHelp.${level}`)"
    data-testid="proof-badge"
  />
  <section
    v-else-if="rows.length"
    class="flex min-w-0 flex-col gap-2 rounded-lg border border-default p-3"
    data-testid="proofs"
  >
    <h3 class="text-sm font-semibold">
      {{ t(proofs![0]!.code.id === findingId ? 'findings.proof.seenOnline' : 'findings.proof.inCode') }}
    </h3>
    <ul class="flex flex-col gap-2">
      <li
        v-for="r in rows"
        :key="r.key"
        class="flex min-w-0 flex-col gap-0.5"
      >
        <span class="flex flex-wrap items-center gap-2">
          <FindingsProofs :level="r.level" />
          <ULink
            :to="r.to"
            class="min-w-0 text-sm font-medium break-all"
          >{{ r.label }}</ULink>
        </span>
        <span class="font-mono text-xs break-all text-muted">{{ r.where }}</span>
        <span class="text-xs text-muted">{{ r.why }}</span>
      </li>
    </ul>
    <span class="text-xs text-muted">{{ t('findings.proof.effect') }}</span>
  </section>
</template>
