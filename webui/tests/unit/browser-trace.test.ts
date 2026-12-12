// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.43 : copie par le worker du journal par étape et des captures du
// navigateur confiné (scan-logs/<scan>/<module>.browser/), puis lecture par
// la console : captures JPEG seulement, jamais de lien suivi, étape sans
// capture valide gardée sans elle.

import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { BROWSER_TRACE_MAX_AGE_MS, copyBrowserTrace, purgeBrowserTraces, readBrowserShot, readBrowserTraces } from '../../server/scans/files'

const JOB = '3f1c2a9e-7b4d-4e2a-9c1f-0a1b2c3d4e5f'
const SCAN = '8b2d4f6a-1c3e-4a5b-8c7d-9e0f1a2b3c4d'
const JPEG = Buffer.concat([Buffer.from([0xFF, 0xD8, 0xFF, 0xE0]), Buffer.alloc(32)])
let root: string
let scans: string
let logs: string

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'scanoria-browser-'))
  scans = join(root, 'scans')
  logs = join(root, 'logs')
  const shots = join(scans, 'results', JOB, 'browser-agent', 'browser')
  await mkdir(shots, { recursive: true })
  await writeFile(join(shots, '0001.jpg'), JPEG)
  await writeFile(join(shots, '0002.jpg'), '<html>pas une image</html>')
  await writeFile(join(root, 'hote.jpg'), JPEG)
  await symlink(join(root, 'hote.jpg'), join(shots, '0003.jpg'))
})
afterEach(async () => {
  await rm(root, { recursive: true, force: true })
})

describe('journal par étape du navigateur', () => {
  it('copie les captures JPEG valides seulement, garde chaque étape, relit le tout', async () => {
    const n = await copyBrowserTrace(scans, JOB, 'browser-agent', logs, SCAN, [
      { t: '2026-12-12T10:00:00.000Z', action: 'goto', ok: true, path: '/', origin: 'explore', shot: '0001.jpg' },
      { action: 'click', ok: true, path: '/x', origin: 'model', shot: '0002.jpg' },
      { action: 'goto', ok: true, path: '/y', origin: 'probe', shot: '0003.jpg' },
      { action: 'fill', ok: false, origin: 'probe' },
    ])
    expect(n).toBe(1)
    const traces = await readBrowserTraces(logs, SCAN)
    expect(traces).toHaveLength(1)
    expect(traces[0]!.module_id).toBe('browser-agent')
    expect(traces[0]!.steps.map(s => s.shot ?? null)).toEqual(['0001.jpg', null, null, null])
    expect(traces[0]!.steps[3]).toEqual({ action: 'fill', ok: false, origin: 'probe' })
    expect(await readBrowserShot(logs, SCAN, 'browser-agent', '0001.jpg')).toEqual(JPEG)
    for (const bad of ['0002.jpg', '0003.jpg', '../x.jpg', '0001.png']) {
      expect(await readBrowserShot(logs, SCAN, 'browser-agent', bad)).toBeNull()
    }
    expect(await readBrowserShot(logs, SCAN, '../browser-agent', '0001.jpg')).toBeNull()
  })

  it('analyse sans navigateur : rien ; journal illisible ou lien : ignoré', async () => {
    expect(await readBrowserTraces(logs, SCAN)).toEqual([])
    await mkdir(join(logs, SCAN, 'browser-agent.browser'), { recursive: true })
    await writeFile(join(logs, SCAN, 'browser-agent.browser', 'steps.json'), '[{"action":"goto","ok":true,"snapshot":"contenu"}]')
    await mkdir(join(logs, SCAN, 'autre.browser'), { recursive: true })
    await writeFile(join(root, 'steps.json'), '[{"action":"goto","ok":true}]')
    await symlink(join(root, 'steps.json'), join(logs, SCAN, 'autre.browser', 'steps.json'))
    expect(await readBrowserTraces(logs, SCAN)).toEqual([])
    expect(JSON.parse(await readFile(join(root, 'steps.json'), 'utf8'))).toHaveLength(1)
  })

  it('captures purgées après la rétention, journal de l’analyse gardé', async () => {
    await copyBrowserTrace(scans, JOB, 'browser-agent', logs, SCAN, [{ action: 'goto', ok: true, shot: '0001.jpg' }])
    await writeFile(join(logs, SCAN, 'browser-agent.log'), 'journal')
    expect(await purgeBrowserTraces(logs, Date.now())).toBe(0)
    expect(await purgeBrowserTraces(logs, Date.now() + BROWSER_TRACE_MAX_AGE_MS + 1000)).toBe(1)
    expect(await readBrowserTraces(logs, SCAN)).toEqual([])
    expect(await readFile(join(logs, SCAN, 'browser-agent.log'), 'utf8')).toBe('journal')
  })
})
