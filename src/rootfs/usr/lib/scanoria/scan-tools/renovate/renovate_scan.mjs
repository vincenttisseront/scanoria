// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Module renovate (0.9, chantier C, H8) : lancé par scanoria-runner dans le
// conteneur jetable de Renovate CE, monté en lecture seule sur /scanoria.
//
// - Tâche de remédiation : /renovate/config.json est la configuration globale
//   construite par le runner (scanoria/forgenet.py) ; le jeton arrive par
//   RENOVATE_TOKEN (variable passée par nom, jamais en argument). Renovate
//   ouvre au plus une PR par dépendance vulnérable ; son rapport
//   (--report-type=file) est converti en SARIF 2.1.0 : un résultat
//   « renovate/pull-request » par PR, avec la branche, le numéro et les
//   montées de version. La console ne les range jamais parmi les résultats :
//   elle les enregistre comme remédiations (table remediations).
// - Banc d'essai (F12, G14), sans réseau ni configuration de remédiation :
//   la configuration d'exemple du banc (/src/config.json, identique à celle
//   que produit le runner) est validée par renovate-config-validator ;
//   « renovate/config-valid » prouve que l'outil et ses options tiennent.
//
// Aucun code du dépôt n'est exécuté ici : Renovate ignore la configuration
// du dépôt (requireConfig « ignored ») et les scripts d'installation.

import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// Sortie fixée par le manifeste : aucun chemin lu en argument n'est écrit.
const OUT = '/out/renovate.sarif'
const CONFIG = '/renovate/config.json'
const MAX_RESULTS = 200
const SAFE = /^[\x20-\x7e]{0,300}$/

function str(v, max = 300) {
  return typeof v === 'string' && v.length <= max && SAFE.test(v) ? v : null
}

function sarif(results) {
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'renovate', informationUri: 'https://github.com/renovatebot/renovate', rules: [
        { id: 'renovate/pull-request', shortDescription: { text: 'Pull request opened or kept by Renovate' } },
        { id: 'renovate/config-valid', shortDescription: { text: 'Renovate configuration accepted' } },
        { id: 'renovate/problem', shortDescription: { text: 'Problem reported by Renovate' } },
      ] } },
      results,
    }],
  }
}

function run(cmd, args, env) {
  const r = spawnSync(cmd, args, { stdio: 'inherit', env: { ...process.env, ...env }, timeout: 3_300_000 })
  if (r.error) {
    console.error(`renovate_scan: ${cmd} could not start (${r.error.code || r.error.message})`)
    return 127
  }
  return r.status ?? 1
}

function upgradesOf(branch) {
  const list = Array.isArray(branch?.upgrades) ? branch.upgrades : []
  return list.slice(0, 20).map(u => ({
    datasource: str(u?.datasource, 40),
    name: str(u?.packageName, 214) ?? str(u?.depName, 214),
    from: str(u?.currentVersion, 64) ?? str(u?.currentValue, 64),
    to: str(u?.newVersion, 64) ?? str(u?.newValue, 64),
    manager: str(u?.manager, 40),
    package_file: str(u?.packageFile, 1024),
  })).filter(u => u.name)
}

export function convert(report) {
  const results = []
  const repos = report && typeof report === 'object' && report.repositories && typeof report.repositories === 'object'
    ? Object.values(report.repositories) : []
  for (const repo of repos) {
    for (const b of Array.isArray(repo?.branches) ? repo.branches : []) {
      const number = Number.isInteger(b?.prNo) && b.prNo > 0 ? b.prNo : null
      const branch = str(b?.branchName, 200)
      if (!number || !branch || !/^[A-Za-z0-9._/-]{1,200}$/.test(branch)) continue
      const upgrades = upgradesOf(b)
      const file = upgrades.find(u => u.package_file)?.package_file
      results.push({
        ruleId: 'renovate/pull-request',
        level: 'note',
        message: { text: `Pull request #${number} (${branch})` },
        ...(file ? { locations: [{ physicalLocation: { artifactLocation: { uri: file } } }] } : {}),
        properties: { branch, pr_number: number, pr_title: str(b?.prTitle, 300), result: str(b?.result, 40), upgrades },
      })
      if (results.length >= MAX_RESULTS) return results
    }
    for (const p of Array.isArray(repo?.problems) ? repo.problems.slice(0, 20) : []) {
      const msg = mask(str(p?.message, 300))
      if (msg) results.push({ ruleId: 'renovate/problem', level: 'warning', message: { text: msg } })
    }
  }
  return results
}

/** Jeton de la forge et tout ce qui ressemble à un secret retirés d'un message de Renovate. */
export function mask(text, token = process.env.RENOVATE_TOKEN) {
  if (!text) return text
  let out = token && token.length >= 8 ? text.split(token).join('[masqué]') : text
  out = out.replace(/(https?:\/\/)[^/@\s]+@/gi, '$1[masqué]@').replace(/\b(token|password|authorization|bearer)\b([=: ]+)\S+/gi, '$1$2[masqué]')
  return out
}

function main() {
  // Tâche de remédiation (jeton présent) sans configuration du runner : jamais « ok » (G13).
  if (!existsSync(CONFIG) && process.env.RENOVATE_TOKEN) {
    console.error('renovate_scan: runner configuration missing')
    return 2
  }
  if (!existsSync(CONFIG)) {
    // Banc d'essai : validation de la configuration d'exemple, hors réseau.
    const rc = run('renovate-config-validator', ['--strict'], { RENOVATE_CONFIG_FILE: '/src/config.json' })
    const results = rc === 0 ? [{ ruleId: 'renovate/config-valid', level: 'note', message: { text: 'configuration accepted' } }] : []
    writeFileSync(OUT, JSON.stringify(sarif(results)))
    return rc === 0 ? 0 : 1
  }
  // Répertoire de travail privé (0700) dans le /tmp jetable du conteneur : HOME, clones,
  // cache et rapport de Renovate ; l'utilisateur 65534 n'a pas de répertoire personnel.
  const work = mkdtempSync(join(tmpdir(), 'renovate-'))
  const base = join(work, 'base')
  const cache = join(work, 'cache')
  const reportPath = join(work, 'report.json')
  mkdirSync(cache, { recursive: true, mode: 0o700 })
  const rc = run('renovate', [`--base-dir=${base}`, `--cache-dir=${cache}`, '--report-type=file', `--report-path=${reportPath}`], { HOME: work })
  if (rc !== 0) return rc
  let report = null
  try {
    report = JSON.parse(readFileSync(reportPath, 'utf8'))
  }
  catch (e) {
    console.error(`renovate_scan: report unreadable (${e.code || e.name})`)
    return 2
  }
  writeFileSync(OUT, JSON.stringify(sarif(convert(report))))
  return 0
}

if (process.argv[1] && process.argv[1].endsWith('renovate_scan.mjs')) {
  if (process.argv[2] !== undefined && process.argv[2] !== OUT) {
    console.error('renovate_scan: unexpected output path')
    process.exit(2)
  }
  process.exit(main())
}
