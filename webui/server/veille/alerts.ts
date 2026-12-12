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
/** Résultats examinés au plus par passe ; le reste à la passe suivante. */
export const MAX_ALERT_FINDINGS = 500

export interface AlertPassReport { baseline: number, alerted: number, notified: number }

interface Known { reasons: string[], baseline: boolean }

/** Raisons déjà couvertes : une exploitation avérée couvre l'exploit outillé. */
function covered(known: readonly string[]): string[] {
  return known.includes('exploited') ? [...known, 'weaponized'] : [...known]
}

/** Une passe ; ne lève pas (une erreur est rendue au journal par l'appelant). */
export async function veilleAlertPass(db: Queryable, opts: { now?: Date } = {}): Promise<AlertPassReport> {
  const report: AlertPassReport = { baseline: 0, alerted: 0, notified: 0 }
  const now = opts.now ?? new Date()
  const started = (await db.query<{ value: { at?: string } | null }>(`SELECT value FROM appliance_settings WHERE key = $1`, [ALERTS_STARTED_KEY])).rows[0]?.value?.at ?? null
  const baselineMode = started === null
  // Corrigé ou faux positif : l'alerte est oubliée ; un retour du même avis alertera de nouveau.
  await db.query(`DELETE FROM veille_alerts va USING findings f WHERE f.id = va.finding_id AND f.status IN ('fixed', 'false-positive')`)
  // Candidats : à haut risque, et sans alerte ou avec une raison pas encore signalée.
  const r = await db.query<VeilleFindingRow & { known: string[] | null, known_baseline: boolean | null }>(
    `SELECT x.*, va.reasons AS known, va.baseline AS known_baseline FROM (
       SELECT ${veilleColumns()} ${veilleFrom()} WHERE ${OPEN_VULN_SQL} AND ${HIGH_RISK_SQL}) x
       LEFT JOIN veille_alerts va ON va.finding_id = x.id::uuid
      WHERE va.finding_id IS NULL
         OR (x.malicious AND NOT 'malicious' = ANY (va.reasons))
         OR (x.exploited AND NOT 'exploited' = ANY (va.reasons))
         OR (NOT x.exploited AND COALESCE(x.maturity, 0) >= 2 AND NOT va.reasons && ARRAY['weaponized', 'exploited'])
      ORDER BY x.activity_at DESC, x.id LIMIT ${MAX_ALERT_FINDINGS}`, [null, []])
  const fresh: { f: VeilleFindingRow, reasons: AlertReason[], added: AlertReason[] }[] = []
  for (const f of r.rows) {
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
  const watches = baselineMode ? [] : await loadWatches(db)
  for (const [projectId, list] of byProject) {
    for (const g of groupByAliases(list, x => findingIds(x.f))) {
      const reasons = ALERT_REASONS.filter(a => g.items.some(x => x.reasons.includes(a)))
      for (const x of g.items) {
        await db.query(
          `INSERT INTO veille_alerts (finding_id, project_id, advisory, reasons, baseline, alerted_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $6)
           ON CONFLICT (finding_id) DO UPDATE SET advisory = EXCLUDED.advisory,
             reasons = ARRAY(SELECT DISTINCT unnest(veille_alerts.reasons || EXCLUDED.reasons) ORDER BY 1),
             baseline = veille_alerts.baseline AND EXCLUDED.baseline,
             alerted_at = CASE WHEN EXCLUDED.baseline THEN veille_alerts.alerted_at ELSE EXCLUDED.alerted_at END,
             updated_at = EXCLUDED.updated_at`,
          [x.f.id, projectId, g.key, x.reasons, baselineMode, now])
      }
      if (baselineMode) {
        report.baseline += g.items.length
        continue
      }
      report.alerted += g.items.length
      // MAL- seul : déjà notifié par chaque analyse (H4).
      const notifiable = g.items.some(x => x.added.some(a => a !== 'malicious'))
      if (!notifiable) continue
      const sent = await notify(db, {
        event: 'veille.alert',
        projectId,
        dedupKey: `veille.alert:${projectId}:${g.key}:${reasons.join(',')}`.slice(0, 200),
        occurredAt: now,
        audience: await audienceOf(db, g.items.map(x => x.f), watches),
        data: {
          title: g.key,
          project: { id: projectId, slug: g.items[0]!.f.project_slug, name: g.items[0]!.f.project_name },
          facts: {
            advisory: g.key,
            aliases: g.ids.filter(i => i !== g.key).slice(0, 5).join(', ') || null,
            reasons: reasons.join(','),
            maturity: Math.max(...g.items.map(x => x.f.maturity ?? 0)),
            threat: Math.max(...g.items.map(x => x.f.threat ?? 0)),
          },
          items: g.items.slice(0, 10).map(x => ({
            kind: 'finding',
            id: x.f.id,
            label: x.f.package?.name ? `${x.f.package.name}${x.f.package.version ? `@${x.f.package.version}` : ''} · ${x.f.title}` : x.f.title,
            severity: x.f.severity,
            detail: x.f.package?.fixed?.length ? `→ ${x.f.package.fixed.slice(0, 3).join(', ')}` : undefined,
          })),
          link: `/veille?q=${encodeURIComponent(g.key)}`,
        },
      })
      if (sent) report.notified++
    }
  }
  if (baselineMode) {
    await db.query(
      `INSERT INTO appliance_settings (key, value, updated_at) VALUES ($1, $2, now()) ON CONFLICT (key) DO NOTHING`,
      [ALERTS_STARTED_KEY, JSON.stringify({ at: now.toISOString(), baseline: report.baseline })])
  }
  return report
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
