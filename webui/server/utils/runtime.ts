// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Démarrage de la console : migrations (si activées), premier administrateur,
// puis boucle d'ingestion des résultats du helper (toutes les 5 s environ).

import { readdir, rm, stat } from 'node:fs/promises'
import { join } from 'node:path'
import { applyMigrations, type Migration } from '../../migrate.mjs'
import { purgeLocal } from '../scans/local'
import { getConfig } from './config'
import { getPool } from './db'
import { consumeBootstrapAdmin } from './bootstrap'
import { IngestMemory, ingestResults, markRunning } from './ingest'
import { readPublishedState } from './appliance'
import { purgeSessions } from './sessions'
import { syncIntel } from '../intel/import'
import { syncWatch } from '../intel/watch'
import { syncAdvisories } from '../intel/advisories'
import { veilleAlertPass } from '../veille/alerts'
import { syncVeille } from '../intel/veille'
import { backfillCorrelationKeys } from '../findings/correlation'
import { packageDatesTick } from '../sbom/dates'
import { upstreamTick } from '../veille/upstream'
import { vigilanceTick } from '../vigilance/tick'
import { triageTick } from '../findings/tick'
import { releaseTick } from '../release/tick'
import { purgeConversations } from '../assistant/conversations'
import { remediationTick } from '../remediation/tick'
import { UUID_V4_RE } from '#shared/schemas'

let readyResolve: () => void
let isReady = false
const readyPromise = new Promise<void>((resolve) => {
  readyResolve = () => {
    isReady = true
    resolve()
  }
})

export function consoleReady(): boolean {
  return isReady
}

/** Attend que la base soit prête ; false après le délai. */
export async function waitReady(timeoutMs = 10_000): Promise<boolean> {
  if (isReady) return true
  let timer: NodeJS.Timeout | undefined
  const timeout = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), timeoutMs)
  })
  const result = await Promise.race([readyPromise.then(() => true), timeout])
  clearTimeout(timer)
  return result
}

const memory = new IngestMemory()
let ingestTimer: NodeJS.Timeout | undefined
let ingestCurrent: Promise<void> | null = null
let stopped = false
let ticks = 0

/**
 * Une passe d'ingestion, appelée au retour de chaque demande. Une demande qui
 * arrive pendant une passe attend sa fin puis passe à son tour : une passe déjà
 * commencée n'a pas lu ce qui a été écrit après elle, et rendre la main sans
 * rien lire donnerait un état périmé.
 */
export async function ingestNow(): Promise<void> {
  while (ingestCurrent) await ingestCurrent
  await ingestPass()
}

/** Passe périodique : ignorée si une passe est déjà en cours. */
async function ingestTick(): Promise<void> {
  if (ingestCurrent) return
  await ingestPass()
}

function ingestPass(): Promise<void> {
  if (!isReady) return Promise.resolve()
  const pass = ingestPassBody().finally(() => {
    ingestCurrent = null
  })
  ingestCurrent = pass
  return pass
}

async function ingestPassBody(): Promise<void> {
  try {
    const cfg = getConfig()
    const pool = getPool()
    const published = await readPublishedState(cfg.stateFile)
    const helper = published.state?.helper as { current?: { id?: string } | null } | undefined
    await markRunning(pool, helper?.current?.id)
    await ingestResults(pool, cfg.requestsDir, memory)
    // 0.5 (B, H5) : dates de publication des composants, par le helper.
    await packageDatesTick(pool, cfg.requestsDir)
    // 0.8 (A, § 7.3) : rapports de release, signature par le helper, statut release-gate, contrat 40.
    await releaseTick(pool, cfg.requestsDir)
    ticks += 1
    // H3 (0.5) : exports EPSS et KEV du helper importés environ chaque minute.
    if (ticks % 12 === 1) await syncIntelNow(pool, cfg.modulesStateFile)
    // 0.6 (B) : versions figées, essais F13, canaris G14, vulnérabilités de l'appliance F19.
    if (ticks % 12 === 1) await vigilanceTick(pool, cfg)
    // 0.9 (C) : correctifs IA vérifiés (I4), Renovate (H8), évaluations des PR (I13).
    if (ticks % 12 === 7) await remediationTick(pool, cfg)
    // 1.3.2 (W13) : alerte immédiate quand un avis à haut risque touche un projet (après l'import des bases).
    if (ticks % 12 === 4) await veilleAlertTick(pool)
    // 1.3.5 (W10) : notes de version amont (une demande par heure au plus, chaque dépôt relu une fois par jour).
    if (ticks % 12 === 10) await upstreamTick(pool, cfg.requestsDir)
    // 0.7 (B) : échéance des exceptions (F5), règles de tri échues (F4), verdicts recalculés.
    if (ticks % 720 === 1) await triageTick(pool).catch((e: unknown) => console.error('[triage] tick error:', (e as Error).message))
    if (ticks % 720 === 1) {
      await purgeSessions(pool)
      // 0.9 (E, I21) : conversations de l'assistant effacées après la rétention (30 jours par défaut).
      await purgeConversations(pool).catch((e: unknown) => console.error('[assistant] purge error:', (e as Error).message))
      await purgeOldUploads(cfg.uploadsDir, await referencedUploads(pool))
      // 1.4.15 : résultats d'analyses locales (7 jours) et tickets d'envoi échus.
      await purgeLocal(pool).catch((e: unknown) => console.error('[local] purge error:', (e as Error).message))
    }
  }
  catch (err) {
    console.error('[ingest] error:', (err as Error).message)
  }
}

async function syncIntelNow(pool: ReturnType<typeof getPool>, modulesStateFile: string): Promise<void> {
  const results = await syncIntel(pool, { modulesStateFile }).catch((err: Error) => {
    console.error('[intel] error:', err.message)
    return []
  })
  for (const r of results) {
    if (r.action === 'imported') console.log(`[intel] ${r.feed}: ${r.rows} CVE imported (${r.changed} changed, ${r.cleared} cleared, ${r.skipped} invalid lines skipped)`)
    else if (r.action === 'cleared') console.log(`[intel] ${r.feed}: feed removed, ${r.cleared} values cleared`)
    else if (r.action === 'error') console.error(`[intel] ${r.feed}: import failed (${r.error})`)
  }
  // 1.3.0 (W1, W8, W15) : changements des avis OSV et fins de vie des produits.
  const veille = await syncVeille(pool, { modulesStateFile }).catch((err: Error) => {
    console.error('[veille] error:', err.message)
    return []
  })
  for (const r of veille) {
    if (r.action === 'imported') console.log(`[veille] ${r.feed}: ${r.rows} lines imported${r.events === undefined ? '' : ` (${r.events} new advisory events)`}, ${r.skipped} invalid lines skipped`)
    else if (r.action === 'cleared') console.log(`[veille] ${r.feed}: feed removed, data cleared`)
    else if (r.action === 'error') console.error(`[veille] ${r.feed}: import failed (${r.error})`)
  }
  // 1.3.1 (W2, W4, W7) : CVE V5 et Vulnrichment, EUVD, maturité d'exploitation.
  const watch = await syncWatch(pool, { modulesStateFile }).catch((err: Error) => {
    console.error('[veille] error:', err.message)
    return []
  })
  // 1.3.3 (W5, W3) : avis et alertes du CERT-FR, CVE du NVD par CPE.
  const advisories = await syncAdvisories(pool, { modulesStateFile }).catch((err: Error) => {
    console.error('[veille] error:', err.message)
    return []
  })
  for (const r of [...watch, ...advisories]) {
    if (r.action === 'imported') console.log(`[veille] ${r.feed}: ${r.rows} lines imported (${r.changed} changed, ${r.cleared} cleared, ${r.skipped} invalid lines skipped)`)
    else if (r.action === 'cleared') console.log(`[veille] ${r.feed}: feed removed, ${r.cleared} values cleared`)
    else if (r.action === 'error') console.error(`[veille] ${r.feed}: import failed (${r.error})`)
  }
}

async function veilleAlertTick(pool: ReturnType<typeof getPool>): Promise<void> {
  const r = await veilleAlertPass(pool).catch((err: Error) => {
    console.error('[veille] alerts error:', err.message)
    return null
  })
  if (r?.baseline) console.log(`[veille] alerts started: ${r.baseline} high-risk findings taken over without alert`)
  if (r?.alerted) console.log(`[veille] ${r.alerted} high-risk findings alerted (${r.notified} notifications)`)
}

/** Archives encore utilisées : celle d'un projet, ou d'une analyse pas encore terminée. */
async function referencedUploads(pool: ReturnType<typeof getPool>): Promise<Set<string>> {
  const { rows } = await pool.query<{ id: string }>(
    `SELECT upload_id::text AS id FROM projects WHERE upload_id IS NOT NULL
     UNION SELECT upload_id::text FROM scans WHERE upload_id IS NOT NULL AND status IN ('queued', 'dispatched', 'running', 'ingesting')`,
  )
  return new Set(rows.map(r => r.id))
}

/**
 * Les téléversements de plus de 24 h sont supprimés (le helper les a copiés),
 * sauf l'archive source d'un projet ou d'une analyse en cours.
 */
async function purgeOldUploads(uploadsDir: string, keep: Set<string>): Promise<void> {
  let names: string[]
  try {
    names = await readdir(uploadsDir)
  }
  catch {
    return
  }
  const limit = Date.now() - 24 * 3600_000
  for (const name of names) {
    if (!UUID_V4_RE.test(name) || keep.has(name.toLowerCase())) continue
    const path = join(uploadsDir, name)
    try {
      const st = await stat(path)
      if (st.isDirectory() && st.mtimeMs < limit) await rm(path, { recursive: true, force: true })
    }
    catch {
      // ignoré
    }
  }
}

export async function startConsole(loadMigrations: () => Promise<Migration[]>): Promise<void> {
  const cfg = getConfig()
  for (let attempt = 1; !stopped; attempt++) {
    try {
      const pool = getPool()
      if (cfg.migrateOnStart) {
        const migrations = await loadMigrations()
        const client = await pool.connect()
        try {
          const applied = await applyMigrations(client, migrations, msg => console.log(`[migrate] ${msg}`))
          if (applied.length) console.log(`[migrate] applied: ${applied.join(', ')}`)
        }
        finally {
          client.release()
        }
      }
      const outcome = await consumeBootstrapAdmin(pool, cfg.bootstrapDir)
      if (outcome !== 'absent') console.log(`[bootstrap] admin.json: ${outcome}`)
      readyResolve()
      break
    }
    catch (err) {
      console.error(`[startup] attempt ${attempt} failed: ${(err as Error).message}`)
      await new Promise(resolve => setTimeout(resolve, Math.min(30_000, 2_000 * attempt)))
    }
  }
  if (stopped) return
  // F16 (0.5) : clé de recoupement des résultats d'avant la 0.5, par lots, une seule fois.
  void backfillCorrelationKeys(getPool())
    .then((r) => {
      if (r.scanned) console.log(`[correlation] backfill: ${r.scanned} findings scanned, ${r.updated} keys set`)
    })
    .catch(err => console.error('[correlation] backfill error:', (err as Error).message))
  ingestTimer = setInterval(() => void ingestTick(), cfg.ingestIntervalMs)
  ingestTimer.unref()
  void ingestTick()
}

export function stopConsole(): void {
  stopped = true
  if (ingestTimer) clearInterval(ingestTimer)
}
