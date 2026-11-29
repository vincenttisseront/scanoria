// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Volet console de tests/b47-live.sh (0.10, chantier B, H10) contre un VRAI
// registre OCI (image registry en conteneur, TLS par une AC jetable) et la
// base de la console migrée (SCANORIA_B47_DB). Deux phases, choisies par
// SCANORIA_B47_PHASE :
//   discover : registre déclaré, découverte (dépôt, étiquette, empreinte),
//              image rattachée au projet par son étiquette OCI source, archive
//              OCI déposée pour le runner, analyse « registry » en file ;
//              seconde découverte sans effet (V4) ; écrit stage.json ;
//   ingest   : sorties réelles du runner (Trivy, Grype, Syft sur l'archive)
//              lues, SBOM ingéré, analyse terminée, empreinte notée analysée,
//              puis re-corrélation F3 de l'image (registry_image_id repris).
// Sauté hors de b47-live.

import { randomBytes } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createRegistryTransport, setRegistryTransport } from '../../server/deploy/registry'
import { hashPassword } from '../../server/utils/password'
import { createRegistry } from '../../server/registries/service'
import { discoverRegistry } from '../../server/registries/discover'
import { defaultIntegrations } from '../../server/scans/integrations'
import { enqueueRecorrelation, recorrelationSource } from '../../server/scans/recorrelate'

const PHASE = process.env.SCANORIA_B47_PHASE ?? ''
const DB = process.env.SCANORIA_B47_DB ?? ''
const DIR = process.env.SCANORIA_B47_DIR ?? ''
const REGISTRY = process.env.SCANORIA_B47_REGISTRY ?? ''
const IMAGES = process.env.SCANORIA_B47_IMAGES ?? ''

describe.skipIf(!DB || !PHASE.match(/^(discover|ingest)$/))(`registre OCI réel de b47-live (${PHASE})`, () => {
  let pool: pg.Pool

  beforeAll(async () => {
    pool = new pg.Pool({ connectionString: DB, max: 4 })
    setRegistryTransport(createRegistryTransport({ ca: await readFile(process.env.SCANORIA_B47_CA ?? '', 'utf8'), refuseAddress: () => false }))
  })
  afterAll(async () => {
    setRegistryTransport()
    await pool?.end()
  })

  it.runIf(PHASE === 'discover')('découverte : empreinte, projet par l\'étiquette source, archive pour le runner, idempotente', async () => {
    const admin = (await pool.query<{ id: string }>(
      `INSERT INTO users (username, display_name, role, password_hash) VALUES ('b47', 'b47', 'admin', $1) RETURNING id::text`,
      [await hashPassword(randomBytes(24).toString('base64url'))])).rows[0]!.id
    const project = (await pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id, default_branch)
       VALUES ('piege', 'Piège', 'git', 'https://forge.exemple.test/equipe/piege.git', (SELECT id FROM profiles WHERE slug = 'rapide'),
               (SELECT id FROM gates WHERE slug = 'defaut'), 'main') RETURNING id::text`)).rows[0]!.id
    const reg = await createRegistry(pool, { name: 'live', kind: 'oci', base_url: REGISTRY }, { type: 'user', userId: Number(admin), username: 'b47' })
    const out = await discoverRegistry(pool, reg.id, { imagesDir: IMAGES })
    expect(out).toMatchObject({ repositories: 1, images: 1, added: 1, attached: 1, enqueued: 1, truncated: false })
    const img = (await pool.query<{ id: string, digest: string, project_id: string, last_scan_id: string, tag: string }>(
      'SELECT id::text, digest, project_id::text, last_scan_id::text, tag FROM registry_images WHERE registry_id = $1', [reg.id])).rows[0]!
    expect(img.project_id).toBe(project)
    expect(img.tag).toBe('v1')
    const scan = (await pool.query<{ trigger: string, ref: string, profile: string, status: string }>(
      `SELECT s.trigger, s.ref, p.slug AS profile, s.status FROM scans s JOIN profiles p ON p.id = s.profile_id WHERE s.id = $1`, [img.last_scan_id])).rows[0]!
    expect(scan).toEqual({ trigger: 'registry', ref: 'image:live/equipe/piege', profile: 'conteneur', status: 'queued' })
    const again = await discoverRegistry(pool, reg.id, { imagesDir: IMAGES })
    expect(again).toMatchObject({ added: 0, enqueued: 0, gone: 0 })
    await writeFile(join(DIR, 'stage.json'), JSON.stringify({ stage_id: img.id, digest: img.digest, scan_id: img.last_scan_id, project_id: project, registry_id: reg.id }))
  })

  it.runIf(PHASE === 'ingest')('sorties réelles : SBOM ingéré, empreinte notée, re-corrélation de l\'image', async () => {
    const stage = JSON.parse(await readFile(join(DIR, 'stage.json'), 'utf8')) as { stage_id: string, digest: string, scan_id: string, project_id: string, registry_id: string }
    const resultDir = process.env.SCANORIA_B47_RESULT ?? ''
    const result = JSON.parse(await readFile(join(resultDir, 'result.json'), 'utf8')) as { status: string, source: { kind: string }, modules: { id: string, status: string, outputs: Record<string, string> }[] }
    expect(result.status).toBe('ok')
    expect(result.source.kind).toBe('image')
    await pool.query(`UPDATE scans SET status = 'ingesting', started_at = now() WHERE id = $1`, [stage.scan_id])
    const syft = result.modules.find(m => m.id === 'syft')!
    expect(await defaultIntegrations.ingestSbomOutput!(pool, { scanId: stage.scan_id, projectId: stage.project_id, moduleId: 'syft', resultDir, path: syft.outputs.cyclonedx! }))
      .toBe('ingested')
    await pool.query(`UPDATE scans SET status = 'done', verdict = 'failed', finished_at = now() WHERE id = $1`, [stage.scan_id])
    const names = (await pool.query<{ name: string }>('SELECT name FROM sbom_components WHERE scan_id = $1', [stage.scan_id])).rows.map(r => r.name)
    expect(names).toContain('minimist')
    // Passage suivant : empreinte analysée, plus jamais remise en file (V4).
    const out = await discoverRegistry(pool, stage.registry_id, { imagesDir: IMAGES })
    expect(out).toMatchObject({ added: 0, enqueued: 0 })
    expect((await pool.query('SELECT scanned_digest FROM registry_images WHERE id = $1', [stage.stage_id])).rows[0]).toEqual({ scanned_digest: stage.digest })
    // Base mise à jour : le SBOM de l'image est re-corrélé sans réanalyse, l'image suivie.
    const rid = await enqueueRecorrelation(pool, { projectId: stage.project_id, sourceScanId: stage.scan_id, feeds: ['trivy-db'] })
    expect(rid).not.toBeNull()
    const re = (await pool.query<{ trigger: string, registry_image_id: string }>('SELECT trigger, registry_image_id::text FROM scans WHERE id = $1', [rid])).rows[0]
    expect(re).toEqual({ trigger: 'recorrelate', registry_image_id: stage.stage_id })
    expect((await recorrelationSource(pool, rid!))?.kind).toBe('sbom')
  })
})
