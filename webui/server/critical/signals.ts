// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P1 (1.2) : table des signaux des zones critiques (docs/CHEMIN-CRITIQUE.md,
// section 3.2). Fonctions pures et déterministes, sans expression régulière
// construite depuis une donnée : un chemin ou un nom de module vient d'un
// dépôt analysé (donnée hostile) et n'est que comparé à des listes fixes.
//
// Un signal dit POURQUOI un fichier est en zone (« path:auth », « import:pg »…) ;
// la console l'affiche tel quel, il ne sert jamais de motif.

import type { CriticalZone } from '#shared/critical'
import { isTestPath } from '#shared/test-paths'

export interface ZoneSignal {
  zone: CriticalZone
  signal: string
}

/** Découpe un segment en mots : séparateurs et frontières camelCase (« AuthGuard » → auth, guard). */
export function words(segment: string): string[] {
  const out: string[] = []
  let cur = ''
  for (let i = 0; i < segment.length && i < 256; i++) {
    const c = segment[i]!
    const alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
    if (!alnum) {
      if (cur) out.push(cur.toLowerCase())
      cur = ''
      continue
    }
    const upper = c >= 'A' && c <= 'Z'
    const prev = segment[i - 1]
    if (upper && cur && prev !== undefined && ((prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9'))) {
      out.push(cur.toLowerCase())
      cur = ''
    }
    cur += c
  }
  if (cur) out.push(cur.toLowerCase())
  return out
}

// Mots de chemin (dossiers et noms de fichiers, sans extension) par zone.
const PATH_WORDS: Array<[CriticalZone, string, readonly string[]]> = [
  ['Z1', 'api', ['routes', 'router', 'controllers', 'controller', 'handlers', 'endpoints', 'webhook', 'webhooks', 'graphql', 'resolvers']],
  ['Z2', 'auth', ['auth', 'authn', 'authz', 'authentication', 'authorization', 'authenticate', 'authorize', 'login', 'logout', 'signin',
    'signup', 'session', 'sessions', 'oauth', 'oauth2', 'oidc', 'saml', 'sso', 'jwt', 'permission', 'permissions', 'rbac', 'acl',
    'password', 'passwords', 'passwd', 'credential', 'credentials', 'mfa', 'totp', 'csrf']],
  ['Z3', 'data', ['crypto', 'cipher', 'encrypt', 'encryption', 'decrypt', 'secret', 'secrets', 'vault', 'keystore', 'kms', 'migrations',
    'migration', 'database', 'db']],
  ['Z7', 'deploy', ['deploy', 'deployment', 'deployments', 'helm', 'charts', 'k8s', 'kubernetes', 'manifests', 'terraform', 'ansible',
    'playbooks', 'argocd', 'flux', 'infra', 'infrastructure', 'production', 'prod']],
]

// Noms de fichiers exacts (insensibles à la casse) par zone.
const FILE_NAMES: Array<[CriticalZone, string, readonly string[]]> = [
  ['Z3', 'secret-file', ['.env', 'id_rsa', 'id_ed25519', 'credentials.json', 'secrets.yml', 'secrets.yaml']],
  ['Z6', 'ci', ['.gitlab-ci.yml', 'jenkinsfile', 'azure-pipelines.yml', 'bitbucket-pipelines.yml', 'codeowners', 'action.yml', 'action.yaml',
    '.npmrc', '.pypirc', '.yarnrc.yml', 'renovate.json', 'dependabot.yml']],
  ['Z6', 'lockfile', ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'poetry.lock', 'pipfile.lock', 'uv.lock',
    'go.sum', 'cargo.lock', 'composer.lock', 'gemfile.lock', 'packages.lock.json']],
  ['Z7', 'deploy-file', ['kustomization.yaml', 'kustomization.yml', 'chart.yaml', 'values.yaml', 'docker-compose.yml', 'docker-compose.yaml',
    'compose.yml', 'compose.yaml', 'procfile', 'nginx.conf', 'serverless.yml']],
  ['Z8', 'agent-file', ['agents.md', 'claude.md', 'gemini.md', '.cursorrules', '.windsurfrules', '.clinerules', 'copilot-instructions.md',
    'mcp.json', '.mcp.json', 'claude_desktop_config.json', 'skill.md']],
]

// Préfixes de dossiers (chemin depuis la racine) par zone.
const DIR_PREFIXES: Array<[CriticalZone, string, readonly string[]]> = [
  ['Z6', 'ci', ['.github/workflows/', '.forgejo/workflows/', '.gitea/workflows/', '.circleci/', '.tekton/', '.buildkite/', '.github/actions/']],
  ['Z8', 'agent-file', ['.cursor/rules/', '.claude/', '.github/prompts/']],
]

// Extensions par zone.
const EXTENSIONS: Array<[CriticalZone, string, readonly string[]]> = [
  ['Z3', 'key-file', ['.pem', '.key', '.p12', '.pfx', '.jks', '.keystore']],
  ['Z7', 'iac', ['.tf', '.tfvars', '.bicep', '.hcl']],
  ['Z8', 'model-file', ['.pkl', '.pickle', '.pt', '.pth', '.h5', '.keras', '.onnx', '.joblib']],
]

/** Dossiers jamais classés : dépendances vendorisées et sorties de construction. */
const IGNORED_DIRS = new Set(['node_modules', 'vendor', 'third_party', 'dist', 'build', '.venv', 'venv', 'site-packages', '.git'])

/** Zones d'un fichier déduites de son seul chemin. Les tests ne portent que Z6 (workflows) et Z8. */
export function pathSignals(path: string): ZoneSignal[] {
  const p = path.replace(/\\/g, '/').replace(/^\.\//, '')
  if (!p || p.length > 1024) return []
  const segs = p.split('/')
  if (segs.some(s => IGNORED_DIRS.has(s.toLowerCase()))) return []
  const base = segs[segs.length - 1]!.toLowerCase()
  const lower = p.toLowerCase()
  const out: ZoneSignal[] = []
  const add = (zone: CriticalZone, signal: string) => {
    if (!out.some(s => s.zone === zone)) out.push({ zone, signal })
  }
  for (const [zone, signal, prefixes] of DIR_PREFIXES) if (prefixes.some(d => lower.startsWith(d))) add(zone, `path:${signal}`)
  for (const [zone, signal, names] of FILE_NAMES) if (names.includes(base)) add(zone, `path:${signal}`)
  if (base.startsWith('.env.')) add('Z3', 'path:secret-file')
  if (base === 'dockerfile' || base === 'containerfile' || base.startsWith('dockerfile.') || base.endsWith('.dockerfile')) add('Z6', 'path:container-build')
  for (const [zone, signal, exts] of EXTENSIONS) if (exts.some(e => base.endsWith(e))) add(zone, `path:${signal}`)
  if (isTestPath(p)) return out.filter(s => s.zone === 'Z6' || s.zone === 'Z8')
  // Mots de chemin : chaque segment, extension retirée pour le dernier.
  const tokens = new Set<string>()
  segs.forEach((s, i) => {
    const name = i === segs.length - 1 && s.includes('.') ? s.slice(0, s.lastIndexOf('.')) : s
    for (const w of words(name)) tokens.add(w)
  })
  for (const [zone, signal, list] of PATH_WORDS) {
    const hit = list.find(w => tokens.has(w))
    if (hit) add(zone, `path:${signal}`)
  }
  return out
}

// Modules importés (relevés par reach-index) qui placent un fichier en zone.
// Correspondance exacte, ou préfixe suivi de « / » ou « . ».
const IMPORTS: Array<[CriticalZone, readonly string[]]> = [
  ['Z2', ['passport', 'jsonwebtoken', 'jose', 'bcrypt', 'bcryptjs', 'argon2', 'express-session', 'next-auth', '@auth/core', 'oauthlib',
    'authlib', 'flask_login', 'django.contrib.auth', 'jwt', 'passlib', 'golang.org/x/oauth2', 'github.com/golang-jwt/jwt',
    'org.springframework.security', 'io.jsonwebtoken', 'org.keycloak']],
  ['Z3', ['crypto', 'node:crypto', 'cryptography', 'Crypto', 'nacl', 'pg', 'mysql', 'mysql2', 'mongodb', 'mongoose', 'sequelize', 'typeorm',
    '@prisma/client', 'knex', 'sqlalchemy', 'psycopg2', 'psycopg', 'pymongo', 'django.db', 'database/sql', 'gorm.io/gorm',
    'github.com/jackc/pgx', 'java.sql', 'javax.persistence', 'jakarta.persistence']],
  ['Z4', ['child_process', 'node:child_process', 'vm', 'node:vm', 'node-serialize', 'subprocess', 'pickle', 'cPickle', 'marshal',
    'shelve', 'dill', 'os/exec']],
  ['Z8', ['openai', 'anthropic', '@anthropic-ai/sdk', 'langchain', '@langchain/core', 'langgraph', 'llama_index', 'ollama', 'mcp',
    '@modelcontextprotocol/sdk', 'crewai', 'autogen']],
]

// Appels (module, symbole) qui placent un fichier en zone même si le module est courant.
const CALLS: Array<[CriticalZone, string, readonly string[]]> = [
  ['Z4', 'os', ['system', 'popen', 'execv', 'execve', 'execl', 'spawnl']],
  ['Z4', 'yaml', ['load', 'unsafe_load']],
]

function moduleIs(module: string, wanted: string): boolean {
  return module === wanted || module.startsWith(`${wanted}/`) || module.startsWith(`${wanted}.`)
}

/** Zone d'un import relevé par reach-index, ou null. */
export function importSignal(module: string): ZoneSignal | null {
  if (!module || module.length > 512) return null
  for (const [zone, list] of IMPORTS) {
    const hit = list.find(w => moduleIs(module, w))
    if (hit) return { zone, signal: `import:${hit}` }
  }
  return null
}

/** Zone d'un appel relevé par reach-index (module et symbole), ou null. */
export function callSignal(module: string, symbol: string): ZoneSignal | null {
  for (const [zone, mod, symbols] of CALLS) {
    if (module === mod && symbols.includes(symbol)) return { zone, signal: `call:${mod}.${symbol}` }
  }
  return importSignal(module)
}
