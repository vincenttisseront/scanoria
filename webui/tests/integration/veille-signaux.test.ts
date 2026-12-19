// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (W9, docs/VEILLE.md) contre un vrai PostgreSQL 16 : signaux des
// registres relus chaque semaine pour les derniers SBOM, même sans nouvelle
// analyse (dépendances directes d'abord, une demande toutes les 6 heures au
// plus) ; un purl pour lequel le registre n'a rien rendu garde une ligne sans
// signaux (et ses derniers signaux connus) ; une demande qui échoue à
// l'application ne bloque pas les suivantes.

import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import type { Queryable } from '../../server/utils/db'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Harness } from '../helpers/console-harness'
import { applyDateResults, datesFromOutput, realDate, refreshStaleSignals } from '../../server/sbom/dates'

describe('dates réelles', () => {
  it('refuse un 30 février que JavaScript accepte', () => {
    expect(realDate('2026-02-28T10:00:00Z')).toBe(true)
    expect(realDate('2026-02-30T10:00:00Z')).toBe(false)
    expect(realDate('2026-13-01T10:00:00Z')).toBe(false)
    expect(realDate('2026-02-28')).toBe(false)
    expect([...datesFromOutput({ dates: { 'pkg:npm/a@1': '2026-02-30T10:00:00Z' } }).keys()]).toEqual([])
  })
})

describe.skipIf(!DATABASE_URL)('veille 1.3.5 : signaux des registres relus (PostgreSQL réel)', () => {
  let h: Harness
  let scanId = ''
  let projectId = ''
  const q = async <T = Record<string, unknown>>(sql: string, params: unknown[] = []) => (await h.db.pool.query(sql, params)).rows as T[]
  const dir = () => `${h.root}/requests`
  const refreshes = () => q<{ id: string, params: { purls: string[], refresh?: boolean } }>(
    `SELECT id::text, params FROM helper_requests WHERE type = 'package-dates' AND params ? 'refresh' ORDER BY created_at`)
  async function component(purl: string, direct: boolean) {
    const m = /^pkg:([^/]+)\/(.+)@(.+)$/.exec(purl)!
    await q(`INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version, licenses, direct, published_at)
             VALUES ($1, $2, $3, $4, $5, $6, '{MIT}', $7, now() - interval '30 days')`, [scanId, projectId, purl, m[1], m[2], m[3], direct])
  }

  beforeAll(async () => {
    h = await startHarness('veille-signaux')
    projectId = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('sig', 'sig', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`))[0]!.id
    // Analyse terminée il y a 10 jours : plus aucune demande par analyse (RECENT), seul le rafraîchissement relit ses signaux.
    scanId = (await q<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, queued_at, finished_at)
       VALUES ($1, 1, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'),
               'done', now() - interval '10 days', now() - interval '10 days') RETURNING id`, [projectId]))[0]!.id
    await component('pkg:npm/frais@1.0.0', true)
    await component('pkg:npm/direct@1.0.0', true)
    await component('pkg:npm/ancien@1.0.0', false)
    await component('pkg:npm/muet@1.0.0', false)
    await component('pkg:generic/outil@1.0.0', true)
    await q(`INSERT INTO package_signals (purl, signals, repo, checked_at) VALUES
      ('pkg:npm/frais@1.0.0', '{}', NULL, now() - interval '1 day'),
      ('pkg:npm/ancien@1.0.0', '{"yanked": {}}', NULL, now() - interval '10 days')`)
    // 1.3.8 : dernière version connue d'une dépendance directe (relue tous les 7 jours, comme les signaux).
    await q(`INSERT INTO package_latest (purl, latest_version, latest_at, checked_at) VALUES ('pkg:npm/frais@1.0.0', '1.0.0', NULL, now() - interval '1 day')`)
  })

  afterAll(async () => {
    await h?.close()
  })

  it('relit les signaux absents ou de plus de 7 jours, dépendances directes d’abord, une demande à la fois', async () => {
    expect(await refreshStaleSignals(h.db.pool, dir())).toBe(3)
    const [req, ...rest] = await refreshes()
    expect(rest).toEqual([])
    // 1.3.8 : dernière version voulue pour la dépendance directe sans ligne package_latest, placée en tête (latest = 1).
    expect(req!.params).toMatchObject({ purls: ['pkg:npm/direct@1.0.0', 'pkg:npm/ancien@1.0.0', 'pkg:npm/muet@1.0.0'], signals: true, latest: 1, refresh: true })
    // Demande encore ouverte : rien de plus.
    expect(await refreshStaleSignals(h.db.pool, dir(), new Date(Date.now() + 7 * 3600_000))).toBe(0)
  })

  it('enregistre les signaux ; sans réponse du registre, une ligne sans signaux qui garde les derniers connus', async () => {
    const [req] = await refreshes()
    await q(`UPDATE helper_requests SET status = 'ok', code = 'OK', finished_at = now(), output = $2 WHERE id = $1`, [req!.id, JSON.stringify({
      dates: { 'pkg:npm/direct@1.0.0': '2026-11-01T10:00:00Z', 'pkg:npm/ancien@1.0.0': null, 'pkg:npm/muet@1.0.0': null },
      signals: { 'pkg:npm/direct@1.0.0': { deprecated: { message: 'remplacé' } }, 'pkg:npm/ancien@1.0.0': null, 'pkg:npm/muet@1.0.0': null },
      latest: { 'pkg:npm/direct@1.0.0': { version: '3.2.0', published: '2026-12-01T00:00:00Z' } },
      stats: { unfinished: 0, offline: false, latest_unfinished: 0 },
    })])
    expect(await applyDateResults(h.db.pool, dir())).toBe(1)
    const rows = await q<{ purl: string, signals: unknown, fresh: boolean }>(
      `SELECT purl, signals, checked_at > now() - interval '1 minute' AS fresh FROM package_signals ORDER BY purl`)
    expect(rows).toEqual([
      { purl: 'pkg:npm/ancien@1.0.0', signals: { yanked: {} }, fresh: true },
      { purl: 'pkg:npm/direct@1.0.0', signals: { deprecated: { message: 'remplacé' } }, fresh: true },
      { purl: 'pkg:npm/frais@1.0.0', signals: {}, fresh: false },
      { purl: 'pkg:npm/muet@1.0.0', signals: null, fresh: true },
    ])
    expect(await q(`SELECT purl, latest_version, latest_at IS NOT NULL AS dated FROM package_latest ORDER BY purl`)).toEqual([
      { purl: 'pkg:npm/direct@1.0.0', latest_version: '3.2.0', dated: true },
      { purl: 'pkg:npm/frais@1.0.0', latest_version: '1.0.0', dated: false },
    ])
    // Tout est frais : rien à relire, même après 6 heures.
    expect(await refreshStaleSignals(h.db.pool, dir(), new Date(Date.now() + 7 * 3600_000))).toBe(0)
    // L'API SBOM ne montre que les vrais signaux.
    const flagged = await q<{ n: number }>(`SELECT count(*)::int AS n FROM package_signals WHERE signals <> '{}'::jsonb`)
    expect(flagged[0]!.n).toBe(2)
  })

  it('demande inachevée : aucune ligne sans signaux (les purl seront redemandés)', async () => {
    await q(`UPDATE package_signals SET checked_at = now() - interval '8 days' WHERE purl = 'pkg:npm/frais@1.0.0'`)
    await q(`UPDATE helper_requests SET created_at = now() - interval '7 hours' WHERE params ? 'refresh'`)
    expect(await refreshStaleSignals(h.db.pool, dir())).toBe(1)
    const req = (await refreshes()).at(-1)!
    expect(req.params.purls).toEqual(['pkg:npm/frais@1.0.0'])
    await q(`UPDATE helper_requests SET status = 'ok', code = 'OK', finished_at = now(), output = $2 WHERE id = $1`, [req.id, JSON.stringify({
      dates: { 'pkg:npm/frais@1.0.0': null }, signals: { 'pkg:npm/frais@1.0.0': null }, stats: { unfinished: 1, offline: false },
    })])
    await applyDateResults(h.db.pool, dir())
    const row = await q<{ old: boolean }>(`SELECT checked_at < now() - interval '7 days' AS old FROM package_signals WHERE purl = 'pkg:npm/frais@1.0.0'`)
    expect(row[0]!.old).toBe(true)
  })

  it('une demande qui échoue est marquée et ne bloque pas les suivantes', async () => {
    const mk = async (purl: string, signals: unknown) => (await q<{ id: string }>(
      `INSERT INTO helper_requests (id, type, origin, file_name, params, status, code, created_at, finished_at, output)
       VALUES (gen_random_uuid(), 'package-dates', 'console', 'x-' || gen_random_uuid() || '.json', $1, 'ok', 'OK', now(), now(), $2) RETURNING id::text`,
      [JSON.stringify({ purls: [purl], signals: true }), JSON.stringify({ dates: {}, signals: { [purl]: signals }, stats: { unfinished: 0 } })]))[0]!.id
    const bad = await mk('pkg:npm/casse@1.0.0', { yanked: {} })
    const good = await mk('pkg:npm/sain@1.0.0', { deprecated: {} })
    let failed = false
    const flaky: Queryable = {
      query: ((sql: string, params?: unknown[]) => {
        if (!failed && sql.includes('INSERT INTO package_signals') && JSON.stringify(params).includes('casse')) {
          failed = true
          return Promise.reject(new Error('panne simulée'))
        }
        return h.db.pool.query(sql, params)
      }) as Queryable['query'],
    }
    const logs: string[] = []
    expect(await applyDateResults(flaky, dir(), m => logs.push(m))).toBe(2)
    expect(logs.join('\n')).toContain('panne simulée')
    const flags = await q<{ id: string, applied: boolean, apply_error: boolean }>(
      `SELECT id::text, params ? 'applied' AS applied, params ? 'apply_error' AS apply_error FROM helper_requests WHERE id = ANY ($1::uuid[])`, [[bad, good]])
    expect(flags.find(f => f.id === bad)).toMatchObject({ applied: true, apply_error: true })
    expect(flags.find(f => f.id === good)).toMatchObject({ applied: true, apply_error: false })
    expect((await q(`SELECT 1 FROM package_signals WHERE purl = 'pkg:npm/sain@1.0.0'`)).length).toBe(1)
  })
})
