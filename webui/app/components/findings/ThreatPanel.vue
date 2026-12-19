<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Menace réelle d'un résultat de vulnérabilité (1.3.1, W2, W4, W7, W14), dans la
fiche : indice de menace et ses facteurs, maturité d'exploitation, puis pour
chaque identifiant l'enregistrement CVE (CVSS, SSVC de la CISA), l'EUVD, les
exploits publics connus (métadonnées seulement), le CERT-FR et le NVD (1.3.3),
les avis CSAF des éditeurs (1.3.4, W6), et les sources consultées
(GET /api/findings/:id/threat). Une maturité sans source d'exploits importée
est dite inconnue, jamais nulle (G15). Les déclarations « non affecté » d'un
éditeur sont une information : un opérateur peut en faire une demande
d'exception (modale de confirmation), approuvée ensuite par un administrateur.
-->

<script setup lang="ts">
import { errorCode } from '~/composables/useApi'
import type { ThreatFactor } from '#shared/threat'
import { certfrUrl } from '#shared/certfr'

const props = defineProps<{ findingId: string }>()

const { t, te } = useI18n()
const { api, errorMessage } = useApi()
const fmt = useFormat()
const toast = useToast()
const session = useSession()

interface ThreatVuln {
  vuln_id: string
  epss: number | null
  kev: boolean
  kev_added: string | null
  cvelist: { state?: 'published' | 'rejected', cvss?: number, cvss_version?: string, cvss_by?: 'cna' | 'adp', cwe?: string[], ssvc_exploitation?: string, ssvc_automatable?: string, ssvc_impact?: string } | null
  euvd: { euvd_id?: string, euvd_exploited?: boolean, euvd_exploited_added?: string } | null
  exploitdb: { edb?: number } | null
  metasploit: { msf_exploit?: number, msf_other?: number } | null
  nuclei: { nuclei?: number } | null
  certfr?: { refs?: string[], count?: number, alert?: string | null, alert_open?: boolean } | null
  nvd?: { status: string, cvss: number | null, cvss_version: string | null } | null
  csaf?: { refs?: { publisher: string, id: string, url: string }[], count?: number, publishers?: string[] } | null
}
interface VendorStatement {
  vuln_id: string
  publisher: string
  doc_id: string
  title: string
  url: string
  released_on: string
  purl: string
  justification: string | null
  requested: boolean
}
interface ThreatOut {
  maturity: number | null
  exploited: boolean
  criticality: number | null
  threat: { score: number, factors: ThreatFactor[] } | null
  vulns: ThreatVuln[]
  truncated?: boolean
  sources: { id: string, imported_at: string | null }[]
  vendor_statements?: VendorStatement[]
  vendor_truncated?: boolean
}

const data = ref<ThreatOut | null>(null)
const loading = ref(false)
const failed = ref(false)

let seq = 0
async function load(id: string) {
  const mine = ++seq
  data.value = null
  failed.value = false
  loading.value = true
  try {
    const out = await api<ThreatOut>(`/api/findings/${encodeURIComponent(id)}/threat`)
    if (mine === seq) data.value = out
  }
  catch {
    if (mine === seq) failed.value = true
  }
  finally {
    if (mine === seq) loading.value = false
  }
}
watch(() => props.findingId, load, { immediate: true })

// 1.3.4 (W6) : demande d'exception d'après une déclaration d'éditeur (operator).
const canRequest = computed(() => session.can('operator'))
const vendor = computed(() => data.value?.vendor_statements ?? [])
const toRequest = ref<VendorStatement | null>(null)
const requestOpen = ref(false)
const requesting = ref(false)
const packageName = computed(() => {
  const raw = toRequest.value?.purl.replace(/^pkg:[^/]+\//, '').replace(/@[^@]*$/, '') ?? ''
  try {
    return decodeURIComponent(raw)
  }
  catch {
    return raw
  }
})
function askRequest(s: VendorStatement) {
  toRequest.value = s
  requestOpen.value = true
}
async function sendRequest() {
  const s = toRequest.value
  if (!s) return
  requesting.value = true
  try {
    await api(`/api/findings/${encodeURIComponent(props.findingId)}/vendor-vex`, { method: 'POST', body: { vuln_id: s.vuln_id, url: s.url } })
    requestOpen.value = false
    toast.add({ title: t('findings.vendor.sent'), color: 'success', icon: 'i-lucide-check' })
    // La demande couvre la CVE pour le paquet du résultat, quelle que soit la déclaration.
    for (const x of vendor.value) if (x.vuln_id === s.vuln_id) x.requested = true
  }
  catch (err) {
    if (errorCode(err) === 'E_EXISTS') {
      // Demandée entre-temps (autre personne, autre onglet) : rien à refaire.
      requestOpen.value = false
      toast.add({ title: t('findings.vendor.requested'), color: 'info', icon: 'i-lucide-info' })
      for (const x of vendor.value) if (x.vuln_id === s.vuln_id) x.requested = true
    }
    else {
      toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
    }
  }
  finally {
    requesting.value = false
  }
}
function justificationText(j: string | null): string | null {
  return j && te(`findings.vendor.justification.${j}`) ? t(`findings.vendor.justification.${j}`) : null
}
/** Adresse d'un avis CSAF : https seulement (déjà contrôlée à l'import). */
const httpsUrl = (u: string) => (/^https:\/\/\S+$/.test(u) ? u : null)

const EXPLOIT_SOURCES = new Set(['exploitdb', 'metasploit-meta', 'nuclei-cves'])
/** Aucune source d'exploits importée : la maturité 0 ne veut rien dire. */
const noExploitSource = computed(() => !!data.value && !data.value.sources.some(s => EXPLOIT_SOURCES.has(s.id) && s.imported_at))
// Maturité inconnue (null) : aucune source d'exploits, ou CVE rejetée ; jamais « aucun exploit ».
const maturityLabel = computed(() => {
  const m = data.value?.maturity
  return typeof m === 'number' ? t(`intel.maturity.${m}`) : null
})
const scoreColor = computed(() => {
  const s = data.value?.threat?.score ?? 0
  return s >= 60 ? 'error' : s >= 30 ? 'warning' : 'neutral'
})

function ssvcText(c: NonNullable<ThreatVuln['cvelist']>): string | null {
  if (!c.ssvc_exploitation && !c.ssvc_automatable && !c.ssvc_impact) return null
  return t('findings.threat.ssvcValues', { exploitation: c.ssvc_exploitation ?? '—', automatable: c.ssvc_automatable ?? '—', impact: c.ssvc_impact ?? '—' })
}
interface Line { key: string, text: string, strong?: boolean, links?: { label: string, href: string }[] }
const NVD_STATUSES = new Set(['received', 'awaiting', 'undergoing', 'analyzed', 'modified', 'deferred'])
function refLinks(refs: string[]): { label: string, href: string }[] {
  return refs.flatMap((r) => {
    const href = certfrUrl(r)
    return href ? [{ label: r, href }] : []
  })
}
/** Lignes lisibles d'un identifiant ; vide si aucune source ne le connaît. */
function lines(v: ThreatVuln): Line[] {
  const out: Line[] = []
  const c = v.cvelist
  if (c?.state === 'rejected') out.push({ key: 'rejected', text: t('findings.threat.rejected') })
  if (c && typeof c.cvss === 'number' && c.cvss_version) {
    out.push({ key: 'cvss', text: `${t('findings.threat.cvss', { version: c.cvss_version, score: c.cvss.toFixed(1) })}${c.cvss_by ? ` (${t(`findings.threat.cvssBy.${c.cvss_by}`)})` : ''}` })
  }
  const ssvc = c ? ssvcText(c) : null
  if (ssvc) out.push({ key: 'ssvc', text: t('findings.threat.ssvc', { values: ssvc }), strong: c?.ssvc_exploitation === 'active' })
  if (v.euvd?.euvd_id || v.euvd?.euvd_exploited) {
    const exploited = v.euvd.euvd_exploited
      ? (v.euvd.euvd_exploited_added ? t('findings.threat.euvdExploited', { date: fmt.date(v.euvd.euvd_exploited_added) }) : t('findings.threat.euvdExploitedUndated'))
      : null
    out.push({ key: 'euvd', text: [t('findings.threat.euvd'), v.euvd.euvd_id, exploited].filter(Boolean).join(' · '), strong: !!exploited })
  }
  if (v.exploitdb?.edb) out.push({ key: 'edb', text: t('findings.threat.edb', { n: v.exploitdb.edb }) })
  if (v.metasploit && ((v.metasploit.msf_exploit ?? 0) + (v.metasploit.msf_other ?? 0)) > 0) {
    out.push({ key: 'msf', text: t('findings.threat.msf', { exploits: v.metasploit.msf_exploit ?? 0, other: v.metasploit.msf_other ?? 0 }), strong: (v.metasploit.msf_exploit ?? 0) > 0 })
  }
  if (v.nuclei?.nuclei) out.push({ key: 'nuclei', text: t('findings.threat.nuclei', { n: v.nuclei.nuclei }), strong: true })
  // 1.3.3 (W5) : publications du CERT-FR ; une alerte compte comme une exploitation avérée.
  const cf = v.certfr
  if (cf && (cf.count ?? 0) > 0) {
    const alert = cf.alert ? t(cf.alert_open ? 'findings.threat.certfrAlertOpen' : 'findings.threat.certfrAlert', { ref: cf.alert }) : null
    out.push({ key: 'certfr', text: [t('findings.threat.certfr', { n: cf.count ?? 0 }), alert].filter(Boolean).join(' · '), strong: !!cf.alert, links: refLinks(cf.refs ?? []) })
  }
  // 1.3.4 (W6) : avis CSAF des éditeurs (les plus récents).
  const cs = v.csaf
  if (cs && (cs.count ?? 0) > 0) {
    const links = (cs.refs ?? []).flatMap((r) => {
      const href = httpsUrl(r.url)
      return href ? [{ label: `${r.publisher} ${r.id}`, href }] : []
    })
    out.push({ key: 'csaf', text: t('findings.threat.csaf', { n: cs.count ?? 0 }), links })
  }
  // 1.3.3 (W3) : note et état d'analyse du NVD.
  const n = v.nvd
  if (n && NVD_STATUSES.has(n.status)) {
    const status = t(`findings.threat.nvdStatus.${n.status}`)
    out.push({ key: 'nvd', text: typeof n.cvss === 'number' && n.cvss_version
      ? t('findings.threat.nvd', { version: n.cvss_version, score: n.cvss.toFixed(1), status })
      : t('findings.threat.nvdUnscored', { status }) })
  }
  return out
}
const known = computed(() => (data.value?.vulns ?? []).map(v => ({ id: v.vuln_id, lines: lines(v) })).filter(v => v.lines.length > 0))
</script>

<template>
  <section
    id="finding-threat"
    data-slot="threat-panel"
    class="space-y-2"
    :aria-busy="loading ? 'true' : undefined"
  >
    <div class="flex items-center gap-2">
      <UIcon
        name="i-lucide-gauge"
        class="size-4 text-muted"
      />
      <h3 class="text-sm font-medium">
        {{ t('findings.threat.title') }}
      </h3>
    </div>

    <UProgress
      v-if="loading"
      size="xs"
      animation="carousel"
      :aria-label="t('findings.threat.loading')"
    />

    <UAlert
      v-else-if="failed"
      color="warning"
      variant="subtle"
      icon="i-lucide-triangle-alert"
      :title="t('findings.threat.failed')"
    />

    <template v-else-if="data">
      <p
        v-if="!data.threat"
        class="text-xs text-muted"
        data-slot="threat-unknown"
      >
        {{ t('findings.threat.unknown') }}
      </p>
      <div
        v-else
        class="flex flex-wrap items-center gap-2 text-xs"
      >
        <UBadge
          :color="scoreColor"
          variant="outline"
          icon="i-lucide-gauge"
          :label="`${t('findings.threat.index')} ${data.threat.score}`"
          :title="t('findings.threat.indexHelp')"
          data-slot="threat-score"
        />
        <UBadge
          v-if="maturityLabel"
          :color="(data.maturity ?? 0) >= 3 ? 'error' : (data.maturity ?? 0) === 2 ? 'warning' : 'neutral'"
          variant="subtle"
          icon="i-lucide-swords"
          :label="t('findings.threat.maturity', { level: maturityLabel })"
          data-slot="threat-maturity"
        />
        <span
          v-if="data.threat.factors.length"
          class="text-muted"
          data-slot="threat-factors"
        >
          {{ t('findings.threat.factors') }}
          <span
            v-for="(f, i) in data.threat.factors"
            :key="f.code"
          >{{ i ? ', ' : '' }}{{ t(`findings.threat.factor.${f.code}`) }} {{ t('findings.threat.points', { n: f.points }) }}</span>
        </span>
      </div>
      <p
        v-if="noExploitSource"
        class="text-xs text-muted"
        data-slot="threat-no-source"
      >
        {{ t('findings.threat.noSource') }}
      </p>

      <ul
        v-if="known.length"
        class="space-y-1.5"
      >
        <li
          v-for="v in known"
          :key="v.id"
          class="text-xs"
          data-slot="threat-vuln"
        >
          <span class="font-mono font-medium">{{ v.id }}</span>
          <ul class="ms-3 mt-0.5 space-y-0.5">
            <li
              v-for="l in v.lines"
              :key="l.key"
              :data-line="l.key"
              :class="l.strong ? 'text-error' : 'text-toned'"
            >
              {{ l.text }}
              <template v-if="l.links?.length">
                ·
                <template
                  v-for="(k, i) in l.links"
                  :key="k.label"
                >
                  {{ i ? ', ' : '' }}<a
                    :href="k.href"
                    target="_blank"
                    rel="noopener noreferrer"
                    class="font-mono hover:underline"
                  >{{ k.label }}</a>
                </template>
              </template>
            </li>
          </ul>
        </li>
      </ul>
      <div
        v-if="vendor.length"
        class="space-y-1 text-xs"
        data-slot="vendor-statements"
      >
        <p class="font-medium">
          {{ t('findings.vendor.title') }}
        </p>
        <p class="text-muted">
          {{ t('findings.vendor.help') }}
        </p>
        <ul class="ms-3 space-y-1">
          <li
            v-for="s in vendor"
            :key="`${s.url}|${s.vuln_id}|${s.purl}`"
            class="text-toned"
            data-slot="vendor-statement"
          >
            <span>{{ t('findings.vendor.line', { publisher: s.publisher, cve: s.vuln_id, purl: s.purl }) }}</span>
            <span v-if="justificationText(s.justification)"> · {{ justificationText(s.justification) }}</span>
            ·
            <a
              v-if="httpsUrl(s.url)"
              :href="httpsUrl(s.url)!"
              target="_blank"
              rel="noopener noreferrer"
              class="hover:underline"
            >{{ t('findings.vendor.document', { id: s.doc_id, date: fmt.day(s.released_on) }) }}</a>
            <span v-else>{{ t('findings.vendor.document', { id: s.doc_id, date: fmt.day(s.released_on) }) }}</span>
            <span
              v-if="s.requested"
              class="ms-1 text-muted"
              data-slot="vendor-requested"
            >· {{ t('findings.vendor.requested') }}</span>
            <UButton
              v-else-if="canRequest"
              size="xs"
              variant="link"
              icon="i-lucide-file-check"
              :label="t('findings.vendor.request')"
              :title="t('findings.vendor.requestHelp')"
              data-slot="vendor-request"
              @click="askRequest(s)"
            />
          </li>
        </ul>
        <p
          v-if="data.vendor_truncated"
          class="text-muted"
          data-slot="vendor-truncated"
        >
          {{ t('findings.vendor.truncated') }}
        </p>
      </div>

      <p
        v-if="data.truncated"
        class="text-xs text-muted"
        data-slot="threat-truncated"
      >
        {{ t('findings.threat.truncated') }}
      </p>

      <details class="text-xs text-muted">
        <summary class="cursor-pointer">
          {{ t('findings.threat.sources') }}
        </summary>
        <ul
          class="ms-3 mt-1 space-y-0.5"
          data-slot="threat-sources"
        >
          <li
            v-for="s in data.sources"
            :key="s.id"
          >
            {{ t('findings.threat.sourceLine', { name: t(`findings.threat.source.${s.id}`), state: s.imported_at ? t('findings.threat.sourceDate', { date: fmt.date(s.imported_at) }) : t('findings.threat.sourceNever') }) }}
          </li>
        </ul>
        <p class="mt-1">
          {{ t('findings.threat.metadataOnly') }}
        </p>
      </details>
    </template>

    <ConfirmModal
      v-model:open="requestOpen"
      :title="t('findings.vendor.confirmTitle')"
      :body="toRequest ? t('findings.vendor.confirmBody', { cve: toRequest.vuln_id, name: packageName, publisher: toRequest.publisher }) : ''"
      :confirm-label="t('findings.vendor.request')"
      :loading="requesting"
      @confirm="sendRequest"
    />
  </section>
</template>
