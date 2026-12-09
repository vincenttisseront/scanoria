// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Mises à jour des modules installés (§ 4.3) : pour chaque module, version et
// empreinte en service face à la dernière version de l'index signé, ce qui
// change (calculé depuis le manifeste : image, licence, ressources, sysctl,
// PostgreSQL, dépendances, nom d'accès), notes publiées par le catalogue,
// risque estimé et blocages. Le contrôle est celui d'une installation
// (buildInstallPlan) : la route de mise à jour et cette vue partagent updatePlan.

import type { UPDATE_RISKS, CatalogModule, InstalledModule, ModuleUpdatePolicy } from './catalog'
import { latestModules } from './catalog'
import { expectedImage, majorMinor, pendingVariant, updateAvailable, type CatalogContext } from './catalog-view'
import { buildInstallPlan, type PlanIssue } from './module-plan'

export type UpdateRisk = typeof UPDATE_RISKS[number]

export type UpdateChange
  = | { kind: 'version', from: string, to: string, level: 'major' | 'minor' | 'patch' | 'other' }
    | { kind: 'variant', feature: string, version: string, from: string | null, to: string | null }
    | { kind: 'image', from: string | null, to: string | null }
    | { kind: 'license', from: string | null, to: string | null }
    | { kind: 'restrictions', from: string | null, to: string | null }
    | { kind: 'resources', key: 'min_ram_mb' | 'min_cpu' | 'disk_mb', from: number | null, to: number }
    | { kind: 'sysctl', key: string, from: string | null, to: string | null }
    | { kind: 'postgres', from: boolean, to: boolean }
    | { kind: 'requires', added: string[], removed: string[] }
    | { kind: 'feeds', added: string[], removed: string[] }
    | { kind: 'hostname', from: string | null, to: string | null }
    | { kind: 'data', variant?: boolean }
    | { kind: 'feature_lost', feature: string }
    | { kind: 'partial' }

const RESOURCE_KEYS = ['min_ram_mb', 'min_cpu', 'disk_mb'] as const

/** « sha256:<hex> » d'une image épinglée (`…@sha256:<hex>`), sinon null. */
export function digestOf(image: string | undefined | null): string | null {
  const m = /@(sha256:[0-9a-f]{64})$/.exec(image ?? '')
  return m ? m[1]! : null
}

/** Niveau d'une montée de version x.y.z (« other » hors de cette forme). */
export function versionLevel(from: string, to: string): 'major' | 'minor' | 'patch' | 'other' {
  const re = /^v?(\d+)\.(\d+)(?:\.(\d+))?/
  const a = re.exec(from)
  const b = re.exec(to)
  if (!a || !b) return 'other'
  if (a[1] !== b[1]) return 'major'
  if (a[2] !== b[2]) return 'minor'
  return 'patch'
}

function setDiff(from: string[], to: string[]) {
  const f = new Set(from)
  const t = new Set(to)
  return {
    added: [...t].filter(x => !f.has(x)).sort((x, y) => x.localeCompare(y)),
    removed: [...f].filter(x => !t.has(x)).sort((x, y) => x.localeCompare(y)),
  }
}

/**
 * Changements entre le module installé et la version cible. Sans empreinte
 * publiée par le helper (installation antérieure à la 1.1), seuls la version et
 * l'image sont comparées : on ne signale jamais un changement que l'on ne voit pas.
 */
export function moduleChanges(installed: InstalledModule, target: CatalogModule): UpdateChange[] {
  const out: UpdateChange[] = []
  if (target.version !== installed.version) {
    out.push({ kind: 'version', from: installed.version, to: target.version, level: versionLevel(installed.version, target.version) })
  }
  const variant = target.version === installed.version ? pendingVariant(installed, target) : null
  // Même version, image de la variante (ex. SonarQube avec le plugin de branches) :
  // c'est un changement d'image, pas une montée de version.
  if (variant) out.push({ kind: 'variant', feature: variant.feature, version: variant.version, from: installed.image_digest ?? null, to: digestOf(variant.image) })
  const toDigest = digestOf(target.image)
  const fromDigest = installed.image_digest ?? null
  const fp = installed.footprint
  // Installation antérieure à la 1.1 : empreinte inconnue (et non absente), comparaison partielle signalée.
  if (!fp) out.push({ kind: 'partial' })
  else if (!variant && (fromDigest || toDigest) && fromDigest !== toDigest) out.push({ kind: 'image', from: fromDigest, to: toDigest })
  if (fp) {
    if (fp.license !== target.license.spdx) out.push({ kind: 'license', from: fp.license, to: target.license.spdx })
    if (fp.restrictions !== target.license.restrictions) out.push({ kind: 'restrictions', from: fp.restrictions, to: target.license.restrictions })
    for (const key of RESOURCE_KEYS) {
      const to = target.resources[key]
      const from = fp.resources[key] ?? null
      if (from !== to) out.push({ kind: 'resources', key, from, to })
    }
    const sysctl = Object.fromEntries(Object.entries(target.needs?.sysctl ?? {}).map(([k, v]) => [k, String(v)]))
    for (const key of [...new Set([...Object.keys(fp.sysctl), ...Object.keys(sysctl)])].sort((a, b) => a.localeCompare(b))) {
      const from = fp.sysctl[key] ?? null
      const to = sysctl[key] ?? null
      if (from !== to) out.push({ kind: 'sysctl', key, from, to })
    }
    const postgres = target.needs?.postgres ?? false
    if (fp.postgres !== postgres) out.push({ kind: 'postgres', from: fp.postgres, to: postgres })
    const req = setDiff(fp.requires, target.requires?.modules ?? [])
    if (req.added.length || req.removed.length) out.push({ kind: 'requires', ...req })
    const feeds = setDiff(fp.feeds, [...(target.requires?.feeds ?? []), ...(target.needs?.feeds ?? [])])
    if (feeds.added.length || feeds.removed.length) out.push({ kind: 'feeds', ...feeds })
    const hostname = target.type === 'service' ? target.hostname ?? null : null
    if (target.type === 'service' && fp.hostname !== hostname) out.push({ kind: 'hostname', from: fp.hostname, to: hostname })
  }
  // Module à état : sa base et ses volumes sont sauvegardés, puis migrés par la nouvelle
  // version ; une variante garde la même version de l'application (rien à migrer).
  // Fonction active (variante) que la version cible ne fournit plus : elle serait retirée.
  if (target.version !== installed.version) {
    const variants = Array.isArray(target.service?.variants) ? target.service.variants as Record<string, unknown>[] : []
    for (const [feature, st] of Object.entries(installed.features ?? {})) {
      if (st.active && !variants.some(v => v?.feature === feature && v.base_version === target.version && majorMinor(v.version) === majorMinor(target.version))) {
        out.push({ kind: 'feature_lost', feature })
      }
    }
  }
  if (installed.type === 'service' && variant) out.push({ kind: 'data', variant: true })
  else if (installed.type === 'service' && out.some(c => c.kind === 'version' || c.kind === 'image' || c.kind === 'partial')) out.push({ kind: 'data' })
  return out
}

const RANK: Record<UpdateRisk, number> = { low: 0, medium: 1, high: 2 }
const maxRisk = (a: UpdateRisk, b: UpdateRisk): UpdateRisk => (RANK[b] > RANK[a] ? b : a)

/**
 * Risque affiché : le plus élevé entre celui des notes du catalogue et celui
 * déduit des changements (rupture annoncée, licence ou réglage noyau : élevé ;
 * version majeure, données migrées, ressources accrues, dépendance ajoutée : moyen).
 */
export function updateRisk(changes: UpdateChange[], target: CatalogModule): { risk: UpdateRisk, reasons: string[] } {
  let risk: UpdateRisk = target.upgrade?.notes?.risk ?? 'low'
  const reasons: string[] = target.upgrade?.notes ? ['notes'] : []
  const bump = (r: UpdateRisk, reason: string) => {
    risk = maxRisk(risk, r)
    if (!reasons.includes(reason)) reasons.push(reason)
  }
  if (target.upgrade?.notes?.breaking) bump('high', 'breaking')
  for (const c of changes) {
    if (c.kind === 'license' || c.kind === 'restrictions') bump('high', 'license')
    else if (c.kind === 'sysctl' || c.kind === 'postgres') bump('high', 'system')
    else if (c.kind === 'version' && c.level === 'major') bump('medium', 'major')
    else if (c.kind === 'data') bump('medium', c.variant ? 'variant' : 'data')
    else if (c.kind === 'resources' && (c.from === null || c.to > c.from)) bump('medium', 'resources')
    else if ((c.kind === 'requires' || c.kind === 'feeds') && c.added.length) bump('medium', 'dependencies')
    else if (c.kind === 'hostname') bump('medium', 'hostname')
    else if (c.kind === 'feature_lost') bump('high', 'featureLost')
    else if (c.kind === 'partial') bump('medium', 'partial')
  }
  return { risk, reasons }
}

/**
 * Contrôle d'une mise à jour, comme une installation (licence à accepter,
 * appliance, conflits, options, ressources), le module lui-même étant retiré
 * des installés. Une dépendance absente n'est jamais installée par une mise à
 * jour : elle bloque.
 */
export function updatePlan(ctx: CatalogContext, installed: InstalledModule, target: CatalogModule, acceptLicenses: string[] = []) {
  const plan = buildInstallPlan(
    [{ id: installed.id, version: target.version, options: installed.options }],
    { ...ctx, installed: ctx.installed.filter(m => m.id !== installed.id), acceptLicenses },
  )
  const blockers: PlanIssue[] = [
    ...plan.blockers,
    ...plan.items.filter(i => i.id !== installed.id).map(i => ({ code: 'E_DEPENDENCY' as const, module: installed.id, other: i.id })),
  ]
  // Même règle que le helper (act_update_module) : seul un module sain ou désactivé se met à jour.
  if (installed.status !== 'healthy' && installed.status !== 'disabled') {
    blockers.push({ code: 'E_PRECONDITION', module: installed.id, other: installed.status })
  }
  // Module gelé à sa version : le helper refuse toute mise à jour tant qu'il n'est pas dégelé.
  if (ctx.policy?.frozen.includes(installed.id)) {
    blockers.push({ code: 'E_FROZEN', module: installed.id, other: installed.version })
  }
  return { plan, blockers }
}

/** Opération de module en cours (installation, mise à jour…) qui touche ce module. */
function busyWith(ctx: CatalogContext, id: string): string | null {
  const op = (ctx.operations ?? []).find(o => !o.finished_at && (o.module === id || (o.items ?? []).some(i => i.id === id)))
  return op ? op.kind : null
}

/** Types mis à jour d'office selon le mode (mêmes règles que autoupdate.py). */
const AUTO_TYPES: Record<ModuleUpdatePolicy['auto'], readonly string[]> = {
  off: [],
  scanners: ['scanner', 'feed'],
  all: ['scanner', 'feed', 'service', 'runner'],
}

/** Le module entre-t-il dans la mise à jour automatique (hors gel) ? null sans politique publiée. */
function autoCovered(policy: ModuleUpdatePolicy | null | undefined, installed: InstalledModule): boolean | null {
  if (!policy) return null
  return AUTO_TYPES[policy.auto].includes(installed.type) && !policy.frozen.includes(installed.id)
}

export function buildModuleUpdates(ctx: CatalogContext) {
  const latest = latestModules(ctx.index)
  const modules = ctx.installed
    .map((installed) => {
      const target = latest.get(installed.id)
      const available = updateAvailable(installed, target)
      const base = {
        id: installed.id,
        name: target?.name ?? installed.id,
        type: installed.type,
        status: installed.status,
        enabled: installed.enabled,
        origin: installed.origin ?? 'official',
        installed: { version: installed.version, digest: installed.image_digest ?? null },
        busy: busyWith(ctx, installed.id),
        frozen: !!ctx.policy?.frozen.includes(installed.id),
        auto: autoCovered(ctx.policy, installed),
        last_error: installed.last_error ?? null,
        last_backup: installed.backups?.[0] ?? null,
      }
      if (!target || !available) {
        // Même version, autre empreinte publiée : jamais appliquée (le helper l'interdit), mais signalée.
        // Variante active (plugin de branches…) : son image est celle attendue, pas celle d'origine.
        const published = target ? digestOf(expectedImage(installed, target)) : null
        const drift = !!target && target.version === installed.version && !!published && !!installed.image_digest && published !== installed.image_digest
        return { ...base, in_catalog: !!target, digest_drift: drift, available: null, changes: [], risk: null, risk_reasons: [], notes: null, upstream: null, licenses_to_accept: [], blockers: [], warnings: [] }
      }
      const changes = moduleChanges(installed, target)
      const variant = changes.find((c): c is Extract<UpdateChange, { kind: 'variant' }> => c.kind === 'variant')
      const { risk, reasons } = updateRisk(changes, target)
      // Licences réputées acceptées pour juger les autres blocages ; celles à
      // accepter sont rendues à part (acceptation dans la modale de mise à jour).
      const { plan, blockers } = updatePlan(ctx, installed, target, [installed.id])
      return {
        ...base,
        in_catalog: true,
        digest_drift: false,
        available: {
          version: target.version,
          digest: variant ? variant.to : digestOf(target.image),
          // Même version, autre image : la console l'affiche comme un changement de variante, pas « x → x ».
          variant: variant ? { feature: variant.feature, version: variant.version } : null,
        },
        changes,
        risk,
        risk_reasons: reasons,
        notes: target.upgrade?.notes ?? null,
        upstream: target.upstream ?? null,
        licenses_to_accept: plan.licenses_to_accept,
        blockers,
        warnings: plan.warnings,
      }
    })
    .sort((a, b) => (Number(!!b.available) - Number(!!a.available)) || a.name.localeCompare(b.name))
  const pending = modules.filter(m => m.available)
  return {
    index: ctx.index
      ? { available: true, version: ctx.index.version, generated_at: ctx.index.generated_at }
      : { available: false, version: null, generated_at: null },
    state_available: ctx.stateAvailable,
    count: pending.length,
    ready: pending.filter(m => !m.blockers.length && !m.busy).map(m => m.id),
    policy: ctx.policy ?? null,
    modules,
    feeds: (ctx.feeds ?? []).map(f => ({ id: f.id, updated_at: f.updated_at ?? null, size_mb: f.size_mb, status: f.status })),
  }
}
