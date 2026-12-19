<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Produits utilisés hors SBOM (1.3.3, W16), dans la page Veille : pour
l'appliance ou un projet, les produits déclarés (base, serveur web, CI,
runtime, Ollama…), les CVE du NVD qui couvrent leur version et les
publications du CERT-FR qui les nomment, les avis CSAF des éditeurs qui les
citent par leur CPE (1.3.4, W6) ; propositions tirées de la détection
(F1), de l'inventaire d'agents (K7) et de l'appliance. Déclarer : opérateur
pour un projet, administrateur pour l'appliance ; retirer passe par une
modale de la console. Indicateur d'attente pendant chaque chargement.
-->

<script setup lang="ts">
import { certfrUrl } from '#shared/certfr'

const props = defineProps<{ projectId?: string }>()

interface Advisory { vuln_id: string, cvss: number | null, severity: string }
interface Publication { ref: string, kind: 'avis' | 'alerte', title: string, revised_on: string, closed_on: string | null }
interface CsafDoc { url: string, publisher: string, doc_id: string, title: string, released_on: string }
interface Product {
  id: string
  project_id: string | null
  vendor: string
  product: string
  version: string | null
  label: string
  suggested_from: string | null
  created_at: string
  nvd: { matched: number, items: Advisory[] } | null
  nvd_known: number
  certfr: Publication[]
  csaf?: CsafDoc[]
}
interface Suggestion { vendor: string, product: string, version: string | null, label: string, suggested_from: string }

const { t } = useI18n()
const { api, errorMessage } = useApi()
const fmt = useFormat()
const toast = useToast()
const session = useSession()

const APPLIANCE = 'appliance'
/** Adresse d'un avis CSAF : https seulement (déjà contrôlée à l'import). */
const httpsUrl = (u: string) => (/^https:\/\/\S+$/.test(u) ? u : null)
const scope = ref<string>(props.projectId ?? APPLIANCE)
const projects = ref<{ id: string, name: string }[]>([])
const scopeItems = computed(() => [
  { label: t('veille.products.appliance'), value: APPLIANCE },
  ...projects.value.map(p => ({ label: p.name, value: p.id })),
])
const projectOf = computed(() => (scope.value === APPLIANCE ? null : scope.value))
const canEdit = computed(() => session.can(projectOf.value ? 'operator' : 'admin'))

const items = ref<Product[] | null>(null)
const suggestions = ref<Suggestion[]>([])
const loading = ref(false)
const error = ref<string | null>(null)

const form = reactive({ label: '', vendor: '', product: '', version: '', suggested_from: null as string | null })
const saving = ref(false)
const toRemove = ref<Product | null>(null)
const removeOpen = ref(false)
const removing = ref(false)

const CPE_RE = /^[a-z0-9][a-z0-9._~!+-]{0,99}$/
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$/
const formValid = computed(() => !!form.label.trim() && CPE_RE.test(form.vendor.trim().toLowerCase()) && CPE_RE.test(form.product.trim().toLowerCase())
  && (!form.version.trim() || VERSION_RE.test(form.version.trim())))

let seq = 0
async function load() {
  const mine = ++seq
  loading.value = true
  error.value = null
  const query = projectOf.value ? { project_id: projectOf.value } : {}
  try {
    const [list, sugg] = await Promise.all([
      api<{ items: Product[] }>('/api/veille/products', { query }),
      api<{ items: Suggestion[] }>('/api/veille/products/suggestions', { query }),
    ])
    if (mine !== seq) return
    items.value = list.items
    suggestions.value = sugg.items
  }
  catch (err) {
    if (mine === seq) error.value = errorMessage(err)
  }
  finally {
    if (mine === seq) loading.value = false
  }
}

const SOURCES = new Set(['language', 'ci', 'iac', 'agents', 'appliance'])
/** Origine lisible d'une proposition (« ci:jenkins » → « CI détectée : jenkins »). */
function sourceText(from: string): string {
  const i = from.indexOf(':')
  const kind = i < 0 ? from : from.slice(0, i)
  return SOURCES.has(kind) ? t(`veille.products.source.${kind}`, { name: i < 0 ? '' : from.slice(i + 1) }) : from
}

function prefill(s: Suggestion) {
  Object.assign(form, { label: s.label, vendor: s.vendor, product: s.product, version: s.version ?? '', suggested_from: s.suggested_from })
}

async function save() {
  if (!formValid.value) return
  saving.value = true
  try {
    await api('/api/veille/products', {
      method: 'POST',
      body: {
        project_id: projectOf.value,
        vendor: form.vendor.trim().toLowerCase(),
        product: form.product.trim().toLowerCase(),
        version: form.version.trim() || null,
        label: form.label.trim(),
        suggested_from: form.suggested_from,
      },
    })
    Object.assign(form, { label: '', vendor: '', product: '', version: '', suggested_from: null })
    toast.add({ title: t('veille.products.saved'), color: 'success', icon: 'i-lucide-check' })
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    saving.value = false
  }
}

function askRemove(p: Product) {
  toRemove.value = p
  removeOpen.value = true
}
async function remove() {
  const p = toRemove.value
  if (!p) return
  removing.value = true
  try {
    await api(`/api/veille/products/${p.id}`, { method: 'DELETE' })
    removeOpen.value = false
    items.value = (items.value ?? []).filter(x => x.id !== p.id)
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    removing.value = false
  }
}

watch(scope, () => {
  items.value = null
  void load()
})
onMounted(async () => {
  void load()
  if (props.projectId) return
  try {
    projects.value = (await api<{ items: { id: string, name: string }[] }>('/api/projects')).items
      .map(p => ({ id: p.id, name: p.name })).sort((a, b) => a.name.localeCompare(b.name))
  }
  catch {
    projects.value = []
  }
})
</script>

<template>
  <div
    class="space-y-3"
    data-testid="veille-products"
    :aria-busy="loading ? 'true' : undefined"
  >
    <p class="text-sm text-muted">
      {{ t('veille.products.help') }}
    </p>

    <UFormField
      v-if="!projectId"
      :label="t('veille.products.scope')"
      class="max-w-sm"
    >
      <USelect
        v-model="scope"
        :items="scopeItems"
        class="w-full"
        data-testid="veille-products-scope"
      />
    </UFormField>

    <UAlert
      v-if="error"
      color="error"
      variant="subtle"
      icon="i-lucide-circle-alert"
      :title="error"
    />
    <div
      v-if="loading && !items"
      class="flex items-center gap-2 text-muted"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="size-4 animate-spin"
      />
      {{ t('app.loading') }}
    </div>

    <UCard v-if="canEdit && suggestions.length">
      <template #header>
        <h2 class="font-semibold">
          {{ t('veille.products.suggestions') }}
        </h2>
      </template>
      <ul class="flex flex-wrap gap-2">
        <li
          v-for="s in suggestions"
          :key="`${s.vendor}:${s.product}`"
        >
          <UButton
            size="sm"
            variant="outline"
            icon="i-lucide-plus"
            :label="s.version ? `${s.label} ${s.version}` : s.label"
            :title="t('veille.products.from', { source: sourceText(s.suggested_from) })"
            :data-testid="`veille-suggestion-${s.product}`"
            @click="prefill(s)"
          />
        </li>
      </ul>
    </UCard>

    <UCard v-if="canEdit">
      <form
        class="grid gap-3 md:grid-cols-5"
        data-testid="veille-product-form"
        @submit.prevent="save"
      >
        <UFormField :label="t('veille.products.label')">
          <UInput
            v-model="form.label"
            :maxlength="200"
            placeholder="PostgreSQL"
            class="w-full"
            data-testid="veille-product-label"
          />
        </UFormField>
        <UFormField :label="t('veille.products.vendor')">
          <UInput
            v-model="form.vendor"
            :maxlength="100"
            placeholder="postgresql"
            class="w-full font-mono"
            data-testid="veille-product-vendor"
          />
        </UFormField>
        <UFormField :label="t('veille.products.product')">
          <UInput
            v-model="form.product"
            :maxlength="100"
            placeholder="postgresql"
            class="w-full font-mono"
            data-testid="veille-product-product"
          />
        </UFormField>
        <UFormField :label="t('veille.products.version')">
          <UInput
            v-model="form.version"
            :maxlength="64"
            placeholder="16.4"
            class="w-full font-mono"
            data-testid="veille-product-version"
          />
        </UFormField>
        <div class="flex items-end">
          <UButton
            type="submit"
            icon="i-lucide-plus"
            :label="t('veille.products.add')"
            :loading="saving"
            :disabled="!formValid"
            data-testid="veille-product-add"
          />
        </div>
        <p class="text-xs text-muted md:col-span-5">
          {{ t('veille.products.cpeHelp') }}
        </p>
      </form>
    </UCard>

    <UCard v-if="items">
      <p
        v-if="!items.length"
        class="text-sm text-muted"
        data-testid="veille-products-empty"
      >
        {{ t('veille.products.empty') }}
      </p>
      <ul
        v-else
        class="divide-y divide-default"
      >
        <li
          v-for="p in items"
          :key="p.id"
          class="space-y-2 py-3"
          :data-testid="`veille-product-${p.product}`"
        >
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-medium">{{ p.label }}</span>
              <span class="font-mono text-xs text-muted">{{ p.vendor }}:{{ p.product }}</span>
              <UBadge
                v-if="p.version"
                color="neutral"
                variant="outline"
                size="sm"
              >
                {{ p.version }}
              </UBadge>
              <UBadge
                v-else
                color="warning"
                variant="subtle"
                size="sm"
                data-slot="no-version"
              >
                {{ t('veille.products.noVersion') }}
              </UBadge>
            </div>
            <UButton
              v-if="canEdit"
              size="xs"
              color="neutral"
              variant="ghost"
              icon="i-lucide-trash-2"
              :aria-label="t('veille.products.remove')"
              :data-testid="`veille-product-remove-${p.product}`"
              @click="askRemove(p)"
            />
          </div>
          <p
            v-if="p.nvd"
            class="text-sm"
            data-slot="nvd"
          >
            <span :class="p.nvd.matched ? 'text-error' : 'text-muted'">{{ t('veille.products.nvdMatched', { n: p.nvd.matched }) }}</span>
            <template v-if="p.nvd.items.length">
              :
              <span
                v-for="(a, i) in p.nvd.items"
                :key="a.vuln_id"
              >{{ i ? ', ' : '' }}<NuxtLink
                :to="{ path: '/veille', query: { q: a.vuln_id } }"
                class="font-mono hover:underline"
              >{{ a.vuln_id }}</NuxtLink><span class="text-xs text-muted"> ({{ a.cvss !== null ? a.cvss.toFixed(1) : t('veille.products.unscored') }})</span></span>
              <span
                v-if="p.nvd.matched > p.nvd.items.length"
                class="text-xs text-muted"
              >{{ ` ${t('veille.products.more', { n: p.nvd.matched - p.nvd.items.length })}` }}</span>
            </template>
          </p>
          <p
            v-else
            class="text-xs text-muted"
            data-slot="nvd-known"
          >
            {{ t('veille.products.nvdKnown', { n: p.nvd_known }) }}
          </p>
          <div
            v-if="p.certfr.length"
            class="text-xs"
            data-slot="certfr"
          >
            <p class="text-muted">
              {{ t('veille.products.certfr') }}
            </p>
            <ul class="ms-3 mt-0.5 space-y-0.5">
              <li
                v-for="c in p.certfr"
                :key="c.ref"
                :class="c.kind === 'alerte' ? 'text-error' : 'text-toned'"
              >
                <a
                  v-if="certfrUrl(c.ref)"
                  :href="certfrUrl(c.ref)!"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="font-mono hover:underline"
                >{{ c.ref }}</a>
                · {{ c.title }} · {{ fmt.day(c.revised_on) }}
              </li>
            </ul>
          </div>
          <div
            v-if="p.csaf?.length"
            class="text-xs"
            data-slot="csaf"
          >
            <p class="text-muted">
              {{ t('veille.products.csaf') }}
            </p>
            <ul class="ms-3 mt-0.5 space-y-0.5">
              <li
                v-for="c in p.csaf"
                :key="c.url"
                class="text-toned"
              >
                {{ c.publisher }} ·
                <a
                  v-if="httpsUrl(c.url)"
                  :href="httpsUrl(c.url)!"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="font-mono hover:underline"
                >{{ c.doc_id }}</a>
                <span
                  v-else
                  class="font-mono"
                >{{ c.doc_id }}</span>
                · {{ c.title }} · {{ fmt.day(c.released_on) }}
              </li>
            </ul>
          </div>
        </li>
      </ul>
    </UCard>

    <ConfirmModal
      v-model:open="removeOpen"
      :title="t('veille.products.removeTitle')"
      :body="toRemove ? t('veille.products.removeBody', { label: toRemove.label }) : ''"
      :confirm-label="t('veille.products.remove')"
      color="error"
      :loading="removing"
      @confirm="remove"
    />
  </div>
</template>
