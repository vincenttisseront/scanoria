// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Journal d'activité d'une analyse (1.1.8) : lecture par curseur du fichier du
// runner (lignes hostiles sautées, ligne incomplète laissée pour plus tard,
// secrets remasqués, sorties réservées aux opérateurs, lien symbolique jamais
// suivi), copie par tentative gardée par le worker, puis mise en forme dans la
// console (étapes traduites, raisons en clair, « en attente de : … »).

import { mkdir, mkdtemp, readFile, rm, symlink, writeFile, appendFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { ACTIVITY_FILE, archivedAttempts, copyActivity, readActivity } from '../../server/scans/activity'
import type { ActivityLine, ActivityScan, ActivityText } from '../../app/utils/activity'
import { consoleLines, formatLine, mergeLines, moduleReasons, reasonText, toPlainText, waitingFor } from '../../app/utils/activity'

const JOB = '1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b'
const SCAN = '6f1c2d3e-4b5a-4c6d-8e7f-90a1b2c3d4e5'
let dir: string
let scansDir: string
let logsDir: string
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'scanoria-activity-'))
  scansDir = join(dir, 'scans')
  logsDir = join(dir, 'logs')
  await mkdir(join(scansDir, 'results', JOB), { recursive: true })
  await mkdir(logsDir, { recursive: true })
})
afterEach(async () => {
  await rm(dir, { recursive: true, force: true })
})

const line = (o: Record<string, unknown>) => `${JSON.stringify(o)}\n`
const file = () => join(scansDir, 'results', JOB, ACTIVITY_FILE)
const read = (offset = 0, attempt = 1, withOutput = true, jobId: string | null = JOB) =>
  readActivity({ scansDir, logsDir, scanId: SCAN, jobId, attempt, offset, withOutput })

describe('lecture du journal du runner', () => {
  it('lit par curseur, laisse la ligne incomplète pour la lecture suivante', async () => {
    await writeFile(file(), line({ seq: 1, ts: '2026-12-03T14:01:00.000Z', lvl: 'info', ev: 'job.start', data: { planned: 3 } })
    + '{"seq":2,"ts":"2026-12-03T14:01:01.000Z","lvl":"info","ev":"source.st')
    const a = await read()
    expect(a!.events.map(e => e.ev)).toEqual(['job.start'])
    expect(a!.eof).toBe(true)
    await appendFile(file(), 'art"}\n')
    const b = await read(a!.next)
    expect(b!.events.map(e => [e.seq, e.ev, e.attempt])).toEqual([[2, 'source.start', 1]])
    const c = await read(b!.next)
    expect(c!.events).toEqual([])
  })

  it('saute les lignes hostiles et remasque les secrets', async () => {
    await writeFile(file(), [
      'pas du json',
      line({ seq: 1, ts: 'hier', lvl: 'info', ev: 'job.start' }),
      line({ seq: 2, ts: '2026-12-03T14:01:00.000Z', lvl: 'fatal', ev: 'job.start' }),
      line({ seq: 3, ts: '2026-12-03T14:01:00.000Z', lvl: 'info', ev: '<script>' }),
      line({ seq: 4, ts: '2026-12-03T14:01:00.000Z', lvl: 'info', ev: 'out', mod: '../etc', text: 'x' }),
      line({ seq: 5, ts: '2026-12-03T14:01:00.000Z', lvl: 'debug', ev: 'out', mod: 'gitleaks', text: 'clone https://user:motdepasse@forge.exemple.test/x.git' }),
      line({ seq: 6, ts: '2026-12-03T14:01:00.000Z', lvl: 'error', ev: 'source.error', data: { 'message': 'Authorization: Bearer abcdef123456', 'Mauvaise-Clé': 1 } }),
      line({ seq: 7, ts: '2026-12-03T14:01:00.000Z', lvl: 'error', ev: 'source.error', data: { message: 'ok', list: ['https://u:p@forge.exemple.test'] } }),
    ].join('\n'))
    const r = await read()
    expect(r!.events.map(e => e.seq)).toEqual([5, 7])
    expect(r!.events[0]!.text).not.toContain('motdepasse')
    expect(JSON.stringify(r!.events)).not.toMatch(/:p@/)
  })

  it('réserve les sorties des conteneurs aux opérateurs', async () => {
    await writeFile(file(), line({ seq: 1, ts: '2026-12-03T14:01:00.000Z', lvl: 'info', ev: 'module.run', mod: 'trivy', data: { command: 'trivy fs /src' } })
    + line({ seq: 2, ts: '2026-12-03T14:01:01.000Z', lvl: 'debug', ev: 'out', mod: 'trivy', text: 'extrait du code' }))
    expect((await read(0, 1, false))!.events.map(e => e.ev)).toEqual(['module.run'])
    expect((await read(0, 1, true))!.events.map(e => e.ev)).toEqual(['module.run', 'out'])
  })

  it('ne suit jamais un lien symbolique', async () => {
    const secret = join(dir, 'secret.jsonl')
    await writeFile(secret, line({ seq: 1, ts: '2026-12-03T14:01:00.000Z', lvl: 'info', ev: 'job.start' }))
    await symlink(secret, file())
    const r = await read()
    expect(r === null || r.events.length === 0).toBe(true)
  })

  it('refuse un curseur ou des identifiants invalides', async () => {
    expect(await readActivity({ scansDir, logsDir, scanId: '../x', jobId: JOB, attempt: 1, offset: 0, withOutput: true })).toBeNull()
    expect(await read(-1)).toBeNull()
    expect(await read(0, 0)).toBeNull()
    expect(await read(0, 1, true, '../../etc')).toBeNull()
  })
})

describe('copie par tentative (worker)', () => {
  it('garde les octets complets, la lecture reprend au même curseur', async () => {
    await writeFile(file(), line({ seq: 1, ts: '2026-12-03T14:01:00.000Z', lvl: 'info', ev: 'job.start' })
    + line({ seq: 2, ts: '2026-12-03T14:01:01.000Z', lvl: 'info', ev: 'job.end' }) + '{"incomplete')
    const live = await read()
    expect(await copyActivity(scansDir, JOB, logsDir, SCAN, 2)).toBe(true)
    expect(await archivedAttempts(logsDir, SCAN)).toEqual([2])
    const kept = await readFile(join(logsDir, SCAN, 'activity-2.jsonl'), 'utf8')
    expect(kept.endsWith('\n')).toBe(true)
    expect(kept).not.toContain('incomplete')
    // La copie est lue même sans tâche (analyse terminée), au même curseur.
    const after = await readActivity({ scansDir, logsDir, scanId: SCAN, jobId: null, attempt: 2, offset: 0, withOutput: true })
    expect(after!.next).toBe(live!.next)
    expect(await copyActivity(scansDir, '../x', logsDir, SCAN, 2)).toBe(false)
    expect(await copyActivity(scansDir, JOB, logsDir, SCAN, 0)).toBe(false)
  })

  it('rien à copier : aucune erreur', async () => {
    await rm(file(), { force: true })
    expect(await copyActivity(scansDir, JOB, logsDir, SCAN, 1)).toBe(false)
    expect(await archivedAttempts(logsDir, SCAN)).toEqual([])
  })
})

// --- Console ---
const KEYS: Record<string, string> = {
  'codes.E_RELAY_UNAVAILABLE': 'Relais IA indisponible',
  'scans.moduleStatus.skipped': 'Ignoré',
  'scans.moduleStatus.ok': 'Réussi',
  'scans.activity.ev.module_end': '{mod} : {status} en {duration}{extra}',
  'scans.activity.ev.source_done': 'Source prête : {commit}, {size}, {mirror}',
  'scans.activity.mirror.hit': 'commit déjà présent',
  'scans.activity.exitCode': 'code {code}',
  'scans.activity.ev.console_finished': 'Analyse terminée : {status}{extra}',
  'scans.statuses.done': 'Terminée',
  'scans.verdicts.inconclusive': 'Non concluant',
  'scans.activity.verdict': 'verdict : {verdict}',
  'scans.activity.failedModules': 'module(s) en échec : {modules}',
  'scans.results': '{count} résultat(s)',
  'scans.activity.wait.queuePosition': 'place libre (position {position})',
  'scans.activity.wait.retry': 'tentative à {at} ({reason})',
  'scans.activity.wait.runner': 'prise en charge',
  'scans.activity.wait.modules': '{modules} ({quiet})',
  'scans.activity.wait.lastOutput': 'dernière sortie il y a {time}',
  'scans.activity.wait.noOutput': 'aucune sortie',
  'scans.activity.wait.source': 'récupération ({quiet})',
  'scans.activity.wait.mirrorLock': 'verrou du miroir',
  'scans.activity.wait.resources': 'mémoire pour {mod}',
  'scans.activity.wait.ingesting': 'calcul du verdict',
  'scans.activity.wait.next': 'suite ({ev})',
}
const x: ActivityText = {
  t: (k, p) => (KEYS[k] ?? k).replace(/\{(\w+)\}/g, (_, n: string) => String(p?.[n] ?? '')),
  te: k => k in KEYS,
  duration: ms => (typeof ms === 'number' ? `${Math.round(ms / 1000)} s` : '—'),
  time: iso => iso.slice(11, 16),
}
const L = (o: Partial<ActivityLine> & { ev: string }): ActivityLine => ({ key: `${o.attempt ?? 1}:${o.ev}:${o.ts}`, ts: '2026-12-03T14:01:00.000Z', lvl: 'info', attempt: 1, ...o })
const scan = (o: Partial<ActivityScan> = {}): ActivityScan => ({
  status: 'running', attempt: 1, queued_at: '2026-12-03T14:00:00.000Z', started_at: '2026-12-03T14:01:00.000Z', finished_at: null, verdict: null, ...o,
})

describe('mise en forme dans la console', () => {
  it('traduit une fin de module avec sa raison en clair et son code', () => {
    const l = L({ ev: 'module.end', mod: 'mcp-scanner-llm', lvl: 'warn', data: { status: 'skipped', duration_ms: 70, code: 'E_RELAY_UNAVAILABLE', message: 'the AI relay is not running' } })
    const out = formatLine(x, l)
    expect(out).toContain('mcp-scanner-llm : Ignoré')
    expect(out).toContain('Relais IA indisponible (E_RELAY_UNAVAILABLE : the AI relay is not running)')
    expect(moduleReasons(x, [l]).get('mcp-scanner-llm')).toContain('Relais IA indisponible')
  })

  it('met en forme les valeurs (commit, taille, miroir)', () => {
    const out = formatLine(x, L({ ev: 'source.done', data: { commit: 'a'.repeat(40), bytes: 2 * 1024 * 1024, mirror: 'hit' } }))
    expect(out).toBe('Source prête : aaaaaaaaaaaa, 2.0 Mio, commit déjà présent')
  })

  it('étape inconnue : code et données affichés tels quels, jamais cachés', () => {
    expect(formatLine(x, L({ ev: 'futur.etape', data: { a: 1, b: ['x', 'y'] } }))).toBe('futur.etape a=1 b=x,y')
  })

  it('sortie d’un outil affichée comme texte', () => {
    expect(formatLine(x, L({ ev: 'out', mod: 'trivy', text: '<b>gras</b>' }))).toBe('<b>gras</b>')
  })

  it('raison sans traduction : message du runner et code', () => {
    expect(reasonText(x, 'E_INCONNU', 'détail')).toBe('détail (E_INCONNU)')
    expect(reasonText(x, null, null)).toBe('')
  })

  it('reconstitue les étapes de la console et les range dans l’ordre', () => {
    const runner = [L({ ev: 'job.start', ts: '2026-12-03T14:01:02.000Z' }), L({ ev: 'job.start', ts: '2026-12-03T14:05:00.000Z', attempt: 2 })]
    const merged = mergeLines(runner, consoleLines(scan({ attempt: 2 }), runner))
    expect(merged.map(l => l.ev)).toEqual(['console.queued', 'console.dispatched', 'job.start', 'job.start', 'console.attempt'])
    const done = consoleLines(scan({ status: 'done', finished_at: '2026-12-03T14:30:00.000Z', verdict: 'passed' }), [])
    expect(done.map(l => l.ev)).toContain('console.finished')
  })

  it('fin d’analyse : verdict et modules en échec nommés, niveau avertissement (1.1.27)', () => {
    const runner = [
      L({ ev: 'module.end', mod: 'trivy', lvl: 'error', ts: '2026-12-03T14:02:00.000Z', data: { status: 'error', exit_code: 1, code: 'E_TOOL_EXIT' } }),
      L({ ev: 'module.end', mod: 'grype', ts: '2026-12-03T14:03:00.000Z', data: { status: 'ok' } }),
      // Échec d'une tentative précédente : déjà relancé, pas repris.
      L({ ev: 'module.end', mod: 'osv-scanner', lvl: 'error', attempt: 0, data: { status: 'error' } }),
    ]
    const fin = consoleLines(scan({ status: 'done', finished_at: '2026-12-03T14:04:00.000Z', verdict: 'inconclusive' }), runner).find(l => l.ev === 'console.finished')!
    expect(fin.lvl).toBe('warn')
    expect(formatLine(x, fin)).toBe('Analyse terminée : Terminée · verdict : Non concluant · module(s) en échec : trivy')
    const ok = consoleLines(scan({ status: 'done', finished_at: '2026-12-03T14:04:00.000Z', verdict: null }), [runner[1]!]).find(l => l.ev === 'console.finished')!
    expect(ok.lvl).toBe('info')
    expect(formatLine(x, ok)).toBe('Analyse terminée : Terminée')
  })

  it('texte brut : une ligne par étape, horodatée', () => {
    const txt = toPlainText(x, [L({ ev: 'out', mod: 'trivy', text: 'bonjour' })])
    expect(txt).toBe('2026-12-03T14:01:00.000Z INFO  [trivy] bonjour\n')
  })
})

describe('en attente de', () => {
  const now = Date.parse('2026-12-03T14:02:00.000Z')
  it('jamais d’analyse active sans explication', () => {
    expect(waitingFor(x, scan({ status: 'queued', queue_position: 3 }), [], now)!.what).toBe('place libre (position 3)')
    expect(waitingFor(x, scan({ status: 'queued', error: { code: 'E_IMAGE_MISSING', message: 'm', retry_at: '2026-12-03T14:10:00.000Z' } }), [], now)!.what)
      .toBe('tentative à 14:10 (m (E_IMAGE_MISSING))')
    expect(waitingFor(x, scan({ status: 'dispatched' }), [], now)!.what).toBe('prise en charge')
    expect(waitingFor(x, scan({ status: 'ingesting' }), [], now)!.what).toBe('calcul du verdict')
    expect(waitingFor(x, scan({ status: 'done' }), [], now)).toBeNull()
  })

  it('modules en cours, avec le silence depuis la dernière sortie', () => {
    const lines = [
      L({ ev: 'module.run', mod: 'sonar-scanner', ts: '2026-12-03T14:01:00.000Z' }),
      L({ ev: 'out', mod: 'sonar-scanner', ts: '2026-12-03T14:01:30.000Z', text: 'INFO' }),
      L({ ev: 'module.run', mod: 'gitleaks', ts: '2026-12-03T14:01:10.000Z' }),
      L({ ev: 'module.end', mod: 'gitleaks', ts: '2026-12-03T14:01:20.000Z' }),
    ]
    const w = waitingFor(x, scan(), lines, now)!
    expect(w.what).toBe('sonar-scanner (dernière sortie il y a 30 s)')
    expect(w.since).toBe('2026-12-03T14:01:00.000Z')
  })

  it('récupération du dépôt, verrou du miroir, place pour un module', () => {
    expect(waitingFor(x, scan(), [L({ ev: 'source.start' })], now)!.what).toBe('récupération (aucune sortie)')
    expect(waitingFor(x, scan(), [L({ ev: 'source.start' }), L({ ev: 'source.mirror_lock' })], now)!.what).toBe('verrou du miroir')
    expect(waitingFor(x, scan(), [L({ ev: 'modules.start' }), L({ ev: 'module.wait_resources', mod: 'sonar-scanner' })], now)!.what).toBe('mémoire pour sonar-scanner')
  })
})
