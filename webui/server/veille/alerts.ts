// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W13) : alerte immédiate. Un avis à haut risque touche un résultat
// ouvert : exploitation avérée (KEV de la CISA ou de l'ENISA, SSVC « active »),
// exploit outillé (Metasploit, Nuclei : maturité 2) ou paquet malveillant
// (MAL-). La passe, lancée chaque minute, enregistre l'alerte (veille_alerts)
// et notifie (veille.alert) les administrateurs et les personnes concernées
// (W17 : responsables des fichiers d'après CODEOWNERS, personnes qui suivent le
// composant). Le ticket (H9/I26) et la PR de montée de version (H8) suivent
// par leurs propres passes, qui lisent veille_alerts.
// - Rien ne se décide ici : ni statut de tri, ni exception, ni verdict.
// - À la mise en service, les résultats déjà à haut risque sont repris sans
//   alerte (aucune rafale à la mise à jour) ; une raison nouvelle alerte ensuite.
// - Un paquet malveillant est déjà notifié à chaque analyse (finding.malicious,
//   H4) : seul, il n'envoie pas d'alerte de veille, mais ticket et PR suivent.

import type { Queryable } from '../utils/db'
import { notify } from '../notify'
import { ALERT_REASONS, alertReasons, groupByAliases, newReasons, type AlertReason } from '#shared/veille'
import { HIGH_RISK_SQL, OPEN_VULN_SQL, findingIds, loadWatches, veilleColumns, veilleFrom, watchedBy, type VeilleFindingRow } from './findings'

/** Réglage : instant de mise en service de l'alerte (avant : reprise sans alerte). */
export const ALERTS_STARTED_KEY = 'veille.alerts_started_at'
/** Résultats examinés au plus par lot ; hors reprise, le reste à la passe suivante. */
export const MAX_ALERT_FINDINGS = 500
/** Reprise à la mise en service : lots de MAX_ALERT_FINDINGS au plus par passe (100 000 résultats). */
const MAX_BASELINE_ROUNDS = 200

export interface AlertPassReport { baseline: number, alerted: number, notified: number, failed: number }

interface Known { reasons: string[], baseline: boolean }
type Candidate = VeilleFindingRow & { known: string[] | null, known_baseline: boolean | null }

/** Raisons déjà couvertes : une exploitation avérée couvre l'exploit outillé. */
function covered(known: readonly string[]): string[] {
  return known.includes('exploited') ? [...known, 'weaponized'] : [...known]
}

/** Candidats : à haut risque, et sans alerte ou avec une raison pas encore signalée. */
async function candidates(db: Queryable, limit: number): Promise<Candidate[]> {
  const r = await db.query<Candidate>(
    `SELECT x.*, va.reasons AS known, va.baseline AS known_baseline FROM (
       SELECT ${veilleColumns()} ${veilleFrom()} WHERE ${OPEN_VULN_SQL} AND ${HIGH_RISK_SQL}) x
       LEFT JOIN veille_alerts va ON va.finding_id = x.id::uuid
      WHERE va.finding_id IS NULL
         OR (x.malicious AND NOT 'malicious' = ANY (va.reasons))
         OR (x.exploited AND NOT 'exploited' = ANY (va.reasons))
         OR (NOT x.exploited AND COALESCE(x.maturity, 0) >= 2 AND NOT va.reasons && ARRAY['weaponized', 'exploited'])
      ORDER BY x.activity_at DESC, x.id LIMIT ${Math.max(1, Math.min(limit, MAX_ALERT_FINDINGS))}`, [null, []])
  return r.rows
}

async function record(db: Queryable, items: { f: VeilleFindingRow, reasons: AlertReason[] }[], projectId: string, key: string, baseline: boolean, now: Date): Promise<void> {
  for (const x of items) {
    await db.query(
      `INSERT INTO veille_alerts (finding_id, project_id, advisory, reasons, baseline, alerted_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $6)
       ON CONFLICT (finding_id) DO UPDATE SET advisory = EXCLUDED.advisory,
         reasons = ARRAY(SELECT DISTINCT unnest(veille_alerts.reasons || EXCLUDED.reasons) ORDER BY 1),
         baseline = veille_alerts.baseline AND EXCLUDED.baseline,
         alerted_at = CASE WHEN EXCLUDED.baseline THEN veille_alerts.alerted_at ELSE EXCLUDED.alerted_at END,
         updated_at = EXCLUDED.updated_at`,
      [x.f.id, projectId, key, x.reasons, baseline, now])
  }
}

/**
 * Une passe ; ne lève pas pour un envoi en échec (compté dans failed, repris à
 * la passe suivante : l'alerte n'est enregistrée qu'une fois l'envoi fait).
 * Même avis, même projet, mêmes raisons : une alerte par jour au plus (un
 * résultat corrigé puis revenu le même jour n'alerte pas deux fois).
 */
export async function veilleAlertPass(db: Queryable, opts: { now?: Date, limit?: number } = {}): Promise<AlertPassReport> {
  const report: AlertPassReport = { baseline: 0, alerted: 0, notified: 0, failed: 0 }
  const now = opts.now ?? new Date()
  const limit = opts.limit ?? MAX_ALERT_FINDINGS
  const day = now.toISOString().slice(0, 10)
  const started = (await db.query<{ value: { at?: string } | null }>(`SELECT value FROM appliance_settings WHERE key = $1`, [ALERTS_STARTED_KEY])).rows[0]?.value?.at ?? null
  const baselineMode = started === null
  // Corrigé ou faux positif : l'alerte est oubliée ; un retour du même avis alertera de nouveau.
  await db.query(`DELETE FROM veille_alerts va USING findings f WHERE f.id = va.finding_id AND f.status IN ('fixed', 'false-positive')`)
  const watches = baselineMode ? [] : await loadWatches(db)
  let complete = !baselineMode
  for (let round = 0; round < (baselineMode ? MAX_BASELINE_ROUNDS : 1); round++) {
    const rows = await candidates(db, limit)
    const fresh: { f: VeilleFindingRow, reasons: AlertReason[], added: AlertReason[] }[] = []
    for (const f of rows) {
      const reasons = alertReasons(f)
      if (!reasons.length) continue
      const known: Known | null = f.known ? { reasons: f.known, baseline: f.known_baseline === true } : null
      const added = newReasons(reasons, covered(known?.reasons ?? []))
      if (!added.length) continue
      fresh.push({ f, reasons, added })
    }
    // Regroupement par alias dans chaque projet : un avis vu par deux outils fait une alerte.
    const byProject = new Map<string, typeof fresh>()
    for (const x of fresh) byProject.set(x.f.project_id, [...(byProject.get(x.f.project_id) ?? []), x])
    for (const [projectId, list] of byProject) {
      for (const g of groupByAliases(list, x => findingIds(x.f))) {
        if (baselineMode) {
          await record(db, g.items, projectId, g.key, true, now)
          report.baseline += g.items.length
          continue
        }
        const reasons = ALERT_REASONS.filter(a => g.items.some(x => x.reasons.includes(a)))
        // MAL- seul : déjà notifié par chaque analyse (H4) ; ticket et PR suivent quand même.
        if (g.items.some(x => x.added.some(a => a !== 'malicious'))) {
          try {
            const sent = await notify(db, {
              event: 'veille.alert',
              projectId,
              dedupKey: `veille.alert:${projectId}:${g.key}:${reasons.join(',')}:${day}`.slice(0, 200),
              occurredAt: now,
              throwOnError: true,
              audience: await audienceOf(db, g.items.map(x => x.f), watches),
              data: alertData(projectId, g.key, g.ids, reasons, g.items.map(x => x.f)),
            })
            if (sent) report.notified++
          }
          catch (err) {
            console.error(`[veille] alert ${g.key}: not recorded: ${(err as Error).message}`)
            report.failed++
            continue
          }
        }
        await record(db, g.items, projectId, g.key, false, now)
        report.alerted += g.items.length
      }
    }
    // Reprise : jusqu'au bout (lots suivants) ; un lot sans rien d'enregistrable clôt la reprise.
    if (baselineMode && (rows.length < Math.min(limit, MAX_ALERT_FINDINGS) || !fresh.length)) {
      complete = true
      break
    }
  }
  if (baselineMode && complete) {
    await db.query(
      `INSERT INTO appliance_settings (key, value, updated_at) VALUES ($1, $2, now()) ON CONFLICT (key) DO NOTHING`,
      [ALERTS_STARTED_KEY, JSON.stringify({ at: now.toISOString(), baseline: report.baseline })])
  }
  return report
}

function alertData(projectId: string, key: string, ids: string[], reasons: AlertReason[], items: VeilleFindingRow[]) {
  return {
    title: key,
    project: { id: projectId, slug: items[0]!.project_slug, name: items[0]!.project_name },
    facts: {
      advisory: key,
      aliases: ids.filter(i => i !== key).slice(0, 5).join(', ') || null,
      reasons: reasons.join(','),
      maturity: Math.max(...items.map(f => f.maturity ?? 0)),
      threat: Math.max(...items.map(f => f.threat ?? 0)),
    },
    items: items.slice(0, 10).map(f => ({
      kind: 'finding',
      id: f.id,
      label: f.package?.name ? `${f.package.name}${f.package.version ? `@${f.package.version}` : ''} · ${f.title}` : f.title,
      severity: f.severity,
      detail: f.package?.fixed?.length ? `→ ${f.package.fixed.slice(0, 3).join(', ')}` : undefined,
    })),
    link: `/veille?q=${encodeURIComponent(key)}`,
  }
}

/**
 * W17 : comptes concernés par des résultats : responsables d'après CODEOWNERS
 * (alias directs ou table de correspondance F6) et personnes qui suivent le
 * composant ou son éditeur. Le rôle et l'adresse sont vérifiés par notify().
 */
export async function audienceOf(db: Queryable, findings: Pick<VeilleFindingRow, 'id' | 'package'>[], watches: Awaited<ReturnType<typeof loadWatches>>): Promise<number[]> {
  const ids = findings.map(f => f.id)
  const r = await db.query<{ id: string }>(
    `SELECT DISTINCT u.id::text FROM findings f CROSS JOIN users u
      WHERE f.id = ANY ($1::uuid[]) AND u.is_active AND u.kind = 'human'
        AND EXISTS (SELECT 1 FROM unnest(f.owners) o
             WHERE lower(o) = '@' || lower(u.username) OR (u.email IS NOT NULL AND lower(o) = lower(u.email))
                OR EXISTS (SELECT 1 FROM owner_mappings m WHERE m.user_id = u.id AND lower(m.owner) = lower(o)
                             AND (m.project_id IS NULL OR m.project_id = f.project_id)))`, [ids])
  const out = new Set(r.rows.map(x => Number(x.id)))
  for (const w of watches) if (findings.some(f => watchedBy(f, [w]))) out.add(w.user_id)
  return [...out].sort((a, b) => a - b)
}
