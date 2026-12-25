<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Sorties IA d'un résultat dans le panneau de détail : pré-tri suggéré à côté
du statut « nouveau » (I3), explication (I2) et traduction de la règle
(I17) ; 0.5 : résultats semblables (I7) et atteignabilité d'une
vulnérabilité de dépendance (I11) ; 0.7 : générateur de règles (I12),
enregistrement confirmé par un administrateur seulement. Sans connecteur IA, rien n'est affiché et rien d'autre ne change
(CLAUDE.md § 3.5). Aucune de ces sorties ne modifie le statut du résultat.
-->

<script setup lang="ts">
import { COUNTER_CATEGORIES } from '#shared/counter-review'

const props = defineProps<{
  findingId: string
  projectId: string
  status?: string
  title?: string
  secret?: boolean
  category?: string
}>()
// I4 : catégories qui reçoivent un correctif (les dépendances passent par Renovate, H8).
const FIX_CATEGORIES = ['sast', 'iac', 'ci', 'lint', 'container']
const fixable = computed(() => !!props.category && FIX_CATEGORIES.includes(props.category))
const disputable = computed(() => (COUNTER_CATEGORIES as readonly string[]).includes(props.category ?? ''))
// I7 : un tri commun fait depuis les semblables rafraîchit la page ; un semblable s'ouvre dans le panneau.
const emit = defineEmits<{ triaged: [], open: [id: string] }>()
</script>

<template>
  <div
    data-slot="finding-ai"
    class="space-y-3"
  >
    <AiTriage
      v-if="status === 'new'"
      :finding-id="findingId"
    />
    <!-- 1.6.12 (Q8) : deux lectures opposées ; rien n'est décidé. -->
    <AiCounterReview
      v-if="!secret && disputable"
      :finding-id="findingId"
    />
    <AiExplanation
      kind="explain-finding"
      :subject-id="findingId"
    />
    <AiRuleTranslation
      v-if="!secret && title"
      :finding-id="findingId"
      :original="title"
    />
    <div
      id="finding-reach"
      class="scroll-mt-4 rounded transition-shadow"
    >
      <AiReachability :finding-id="findingId" />
    </div>
    <AiSimilarFindings
      :finding-id="findingId"
      :project-id="projectId"
      @triaged="emit('triaged')"
      @open="emit('open', $event)"
    />
    <!-- 0.9 (I4) : correctif proposé puis vérifié par le scanner, PR brouillon. -->
    <div
      v-if="!secret && fixable"
      id="finding-fix"
      class="scroll-mt-4 rounded transition-shadow"
    >
      <FindingsFixPanel :finding-id="findingId" />
    </div>
    <AiRuleGenerator
      :finding-id="findingId"
      :default-engine="secret ? 'gitleaks' : 'opengrep'"
    />
  </div>
</template>
