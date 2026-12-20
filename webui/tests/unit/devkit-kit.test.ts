// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Kit développeur (0.9, chantier D, F20) : configuration gitleaks tirée des
// exceptions, hook pre-commit épinglé, lanceur du client, aucun secret,
// installateur POSIX exécuté pour de vrai dans un dépôt Git temporaire.

import { execFileSync, spawnSync } from 'node:child_process'
import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { devkitFiles, gitleaksToml, installerScript, preCommitHook, readSmallFile, scanWrapper, type DevkitInput } from '../../server/devkit/kit'

const IMAGE = `ghcr.io/gitleaks/gitleaks@sha256:${'c'.repeat(64)}`
const PROJECT = { id: '6f1c2d3e-4a5b-4c6d-8e7f-8091a2b3c4d5', slug: 'app' }

function input(over: Partial<DevkitInput> = {}): DevkitInput {
  return {
    version: '0.9.0',
    project: PROJECT,
    consoleUrl: 'https://analyse.exemple.test',
    gitleaks: { image: IMAGE, version: '8.30.1' },
    client: '#!/bin/sh\necho "client $*"\n',
    caPem: '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n',
    exceptions: [
      { kind: 'path', target: { glob: 'tests/**' }, expires_on: '2027-01-01' },
      { kind: 'path', target: { glob: 'docs/*.md', tool: 'gitleaks' }, expires_on: '2027-01-01' },
      { kind: 'path', target: { glob: 'vendor/**', tool: 'trivy' }, expires_on: '2027-01-01' },
      { kind: 'path', target: { glob: 'x\'\'\'y' }, expires_on: '2027-01-01' },
      { kind: 'rule', target: { rule_id: 'generic-api-key', tool: 'gitleaks' }, expires_on: '2027-01-01' },
      { kind: 'rule', target: { rule_id: 'B101', tool: 'bandit' }, expires_on: '2027-01-01' },
      { kind: 'rule', target: { rule_id: 'bad"rule', tool: 'gitleaks' }, expires_on: '2027-01-01' },
    ],
    now: new Date('2026-11-29T08:00:00Z'),
    ...over,
  }
}

describe('configuration gitleaks', () => {
  it('chemins et règles gitleaks seulement, valeurs hostiles écartées', () => {
    const toml = gitleaksToml(input())
    expect(toml).toContain('useDefault = true')
    expect(toml).toContain('disabledRules = ["generic-api-key"]')
    expect(toml).toContain('  \'\'\'^docs/[^/]*\\.md$\'\'\',')
    expect(toml).toContain('  \'\'\'^tests/.*$\'\'\',')
    expect(toml).not.toContain('vendor')
    expect(toml).not.toContain('B101')
    expect(toml).not.toContain('bad')
    expect(toml.match(/'''/g)).toHaveLength(4)
  })

  it('sans exception : règles par défaut seules', () => {
    const toml = gitleaksToml(input({ exceptions: [] }))
    expect(toml).not.toContain('allowlists')
    expect(toml).not.toContain('disabledRules')
  })
})

describe('fichiers du kit', () => {
  it('aucun jeton, adresse et projet seulement, fichiers attendus', () => {
    const files = devkitFiles(input())
    expect(files.map(f => f.path)).toEqual([
      '.scanoria/README.md', '.scanoria/gitleaks.toml', '.scanoria/hooks/pre-commit', '.scanoria/scanoria.env', '.scanoria/scan',
      '.scanoria/devkit.json', '.scanoria/vscode/extensions.json', '.scanoria/vscode/settings.json', '.scanoria/bin/scanoria-scan', '.scanoria/scanoria-ca.crt',
      '.scanoria/mcp/claude-code.json',
    ])
    expect(JSON.parse(files.at(-1)!.content)).toEqual({ mcpServers: { scanoria: { type: 'http', url: 'https://analyse.exemple.test/mcp' } } })
    const env = files.find(f => f.path === '.scanoria/scanoria.env')!.content
    expect(env).toContain('SCANORIA_URL=https://analyse.exemple.test\n')
    expect(env).toContain(`SCANORIA_PROJECT=${PROJECT.id}\n`)
    expect(env).not.toMatch(/TOKEN/)
    const all = files.map(f => f.content).join('\n')
    expect(all).not.toMatch(/scn_[A-Za-z0-9]{8}/)
    expect(JSON.parse(files.find(f => f.path === '.scanoria/vscode/extensions.json')!.content)).toEqual({ recommendations: ['MS-SarifVSCode.sarif-viewer'] })
    expect(JSON.parse(files.find(f => f.path === '.scanoria/devkit.json')!.content)).toMatchObject({ scanoria: '0.9.0', gitleaks: { version: '8.30.1', image: IMAGE } })
    expect(files.filter(f => f.executable).map(f => f.path)).toEqual(['.scanoria/hooks/pre-commit', '.scanoria/scan', '.scanoria/bin/scanoria-scan'])
    const readme = files[0]!.content
    expect(readme).toContain('## Français')
    expect(readme).toContain('## English')
    expect(readme).toContain('git config core.hooksPath .scanoria/hooks')
  })

  it('pont stdio MCP (1.4.4) : exécutable, configuration Claude Desktop sans jeton', () => {
    const bridge = '#!/usr/bin/env node\n// pont\n'
    const files = devkitFiles(input({ mcpBridge: bridge }))
    expect(files.find(f => f.path === '.scanoria/bin/scanoria-mcp')).toEqual({ path: '.scanoria/bin/scanoria-mcp', content: bridge, executable: true })
    const desktop = JSON.parse(files.find(f => f.path === '.scanoria/mcp/claude-desktop.json')!.content) as { mcpServers: { scanoria: { command: string, args: string[], env: Record<string, string> } } }
    expect(desktop.mcpServers.scanoria.command).toBe('node')
    expect(desktop.mcpServers.scanoria.args[0]).toMatch(/\.scanoria\/bin\/scanoria-mcp$/)
    expect(desktop.mcpServers.scanoria.env.SCANORIA_MCP_URL).toBe('https://analyse.exemple.test/mcp')
    expect(desktop.mcpServers.scanoria.env.SCANORIA_MCP_TOKEN).not.toMatch(/^scp_[A-Za-z0-9]{40}$/)
    expect(desktop.mcpServers.scanoria.env.SCANORIA_CA_FILE).toMatch(/scanoria-ca\.crt$/)
    expect(JSON.parse(devkitFiles(input({ mcpBridge: bridge, caPem: null })).find(f => f.path === '.scanoria/mcp/claude-desktop.json')!.content).mcpServers.scanoria.env.SCANORIA_CA_FILE).toBeUndefined()
    // Sans adresse de console : aucune configuration MCP.
    expect(devkitFiles(input({ mcpBridge: bridge, consoleUrl: null })).some(f => f.path.startsWith('.scanoria/mcp/'))).toBe(false)
  })

  it('sans client, sans AC, sans adresse ni gitleaks : kit réduit, jamais une adresse inventée', () => {
    const files = devkitFiles(input({ client: null, caPem: null, consoleUrl: 'http://192.0.2.10', gitleaks: null }))
    expect(files.map(f => f.path)).not.toContain('.scanoria/bin/scanoria-scan')
    expect(files.map(f => f.path)).not.toContain('.scanoria/scanoria-ca.crt')
    expect(files.find(f => f.path === '.scanoria/scanoria.env')!.content).toContain('SCANORIA_URL=\n')
    expect(preCommitHook(null)).toContain('IMAGE=""')
    expect(preCommitHook({ image: 'ghcr.io/gitleaks/gitleaks:latest', version: '8' })).toContain('IMAGE=""\nVERSION=""')
  })

  it('entrées invalides refusées', () => {
    expect(() => devkitFiles(input({ project: { id: 'x', slug: 'app' } }))).toThrow('E_DEVKIT_INPUT')
    expect(() => devkitFiles(input({ project: { ...PROJECT, slug: 'A B' } }))).toThrow('E_DEVKIT_INPUT')
    expect(() => devkitFiles(input({ version: '$(id)' }))).toThrow('E_DEVKIT_INPUT')
    expect(() => installerScript([{ path: '../evil', content: '', executable: false }], '0.9.0')).toThrow('E_DEVKIT_PATH')
    expect(() => installerScript([{ path: '.scanoria/a/../../b', content: '', executable: false }], '0.9.0')).toThrow('E_DEVKIT_PATH')
  })

  it('hook : image épinglée, sans réseau ni privilège, échec fermé', () => {
    const hook = preCommitHook({ image: IMAGE, version: '8.30.1' })
    expect(hook).toContain(`IMAGE="${IMAGE}"`)
    expect(hook).toContain('--network=none --read-only --cap-drop=ALL')
    expect(hook).toContain('--security-opt=no-new-privileges')
    expect(hook).toContain('git --pre-commit --staged --redact')
    expect(hook.trimEnd().endsWith('exit 1')).toBe(true)
    expect(scanWrapper()).not.toMatch(/\. "\$DIR\/scanoria.env"|source /)
  })
})

describe('installateur exécuté', () => {
  let dir: string
  let repo: string
  let bin: string
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'scanoria-devkit-'))
    repo = join(dir, 'repo')
    bin = join(dir, 'bin')
    await mkdir(repo)
    await mkdir(bin)
    execFileSync('git', ['init', '-q', repo])
    // PATH réduit : ni podman ni docker, un faux gitleaks qui note ses arguments.
    for (const tool of ['git', 'sh', 'sed', 'cat', 'dirname', 'head', 'mkdir', 'chmod', 'cp', 'pwd']) {
      const p = execFileSync('sh', ['-c', `command -v ${tool}`]).toString().trim()
      if (p.startsWith('/')) await symlink(p, join(bin, tool))
    }
    await writeFile(join(bin, 'gitleaks'), `#!/bin/sh\nif [ "$1" = version ]; then echo "\${FAKE_VERSION:-v8.30.1}"; exit 0; fi\necho "$@" > "${dir}/gitleaks.args"\nexit "\${FAKE_RC:-0}"\n`)
    await chmod(join(bin, 'gitleaks'), 0o755)
  })
  afterAll(async () => {
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  function run(cmd: string, args: string[], env: Record<string, string> = {}) {
    return spawnSync(cmd, args, { cwd: repo, env: { PATH: bin, HOME: dir, ...env }, encoding: 'utf8' })
  }

  it('écrit le kit, garde un .vscode existant, puis le hook et le lanceur fonctionnent', async () => {
    await mkdir(join(repo, '.vscode'))
    await writeFile(join(repo, '.vscode/settings.json'), '{"mine": true}\n')
    const files = devkitFiles(input())
    // Une ligne de contenu identique au délimiteur ne casse jamais le texte cité.
    files.push({ path: '.scanoria/piege.txt', content: 'fin\n$(id)\n\'quote\'\n', executable: false })
    await writeFile(join(dir, 'install.sh'), installerScript(files, '0.9.0'))
    const out = run(join(bin, 'sh'), [join(dir, 'install.sh')])
    expect(out.status, out.stderr).toBe(0)
    expect(await readFile(join(repo, '.scanoria/piege.txt'), 'utf8')).toBe('fin\n$(id)\n\'quote\'\n')
    expect(await readFile(join(repo, '.vscode/settings.json'), 'utf8')).toBe('{"mine": true}\n')
    expect(JSON.parse(await readFile(join(repo, '.vscode/extensions.json'), 'utf8')).recommendations).toEqual(['MS-SarifVSCode.sarif-viewer'])
    expect(out.stdout).toContain('.vscode/settings.json')
    expect((await stat(join(repo, '.scanoria/hooks/pre-commit'))).mode & 0o111).toBeTruthy()
    for (const f of files) {
      if (f.path === '.scanoria/piege.txt') continue
      expect(await readFile(join(repo, f.path), 'utf8'), f.path).toBe(f.content)
    }

    // Hook : gitleaks local de la bonne version.
    const hook = run(join(repo, '.scanoria/hooks/pre-commit'), [])
    expect(hook.status, hook.stderr).toBe(0)
    expect(await readFile(join(dir, 'gitleaks.args'), 'utf8')).toContain(`git --pre-commit --staged --redact --no-banner --config ${repo}/.scanoria/gitleaks.toml ${repo}`)
    expect(run(join(repo, '.scanoria/hooks/pre-commit'), [], { FAKE_RC: '1' }).status).toBe(1)
    const wrong = run(join(repo, '.scanoria/hooks/pre-commit'), [], { FAKE_VERSION: 'v8.0.0' })
    expect(wrong.status).toBe(1)
    expect(wrong.stderr).toContain('8.30.1')

    // Lanceur : adresse, projet et AC du kit, arguments transmis.
    const scan = run(join(repo, '.scanoria/scan'), ['--ref', 'main'])
    expect(scan.status, scan.stderr).toBe(0)
    expect(scan.stdout).toBe(`client --url https://analyse.exemple.test --project ${PROJECT.id} --cacert ${repo}/.scanoria/scanoria-ca.crt --ref main\n`)
    await writeFile(join(repo, '.scanoria/scanoria.env'), 'SCANORIA_URL=$(id)\nSCANORIA_PROJECT=x\n')
    expect(run(join(repo, '.scanoria/scan'), []).status).toBe(2)
  })

  it('hors d’un dépôt Git : refus', async () => {
    await writeFile(join(dir, 'install2.sh'), installerScript(devkitFiles(input()), '0.9.0'))
    const out = spawnSync(join(bin, 'sh'), [join(dir, 'install2.sh')], { cwd: dir, env: { PATH: bin, HOME: dir, GIT_CEILING_DIRECTORIES: dir }, encoding: 'utf8' })
    expect(out.status).toBe(2)
  })

  it('sans moyen de lancer gitleaks : commit refusé', async () => {
    await rm(join(bin, 'gitleaks'))
    const hook = run(join(repo, '.scanoria/hooks/pre-commit'), [])
    expect(hook.status).toBe(1)
    expect(hook.stderr).toContain('podman')
  })

  it('lecture bornée d’un petit fichier : lien, taille et préfixe contrôlés', async () => {
    await writeFile(join(dir, 'ok.txt'), '#!/bin/sh\n')
    await symlink(join(dir, 'ok.txt'), join(dir, 'lien.txt'))
    expect(await readSmallFile(join(dir, 'ok.txt'), 100, '#!/bin/sh')).toBe('#!/bin/sh\n')
    expect(await readSmallFile(join(dir, 'lien.txt'), 100, '#!/bin/sh')).toBeNull()
    expect(await readSmallFile(join(dir, 'ok.txt'), 3, '#!/bin/sh')).toBeNull()
    expect(await readSmallFile(join(dir, 'ok.txt'), 100, '-----BEGIN')).toBeNull()
    expect(await readSmallFile(join(dir, 'absent'), 100, '')).toBeNull()
  })
})
