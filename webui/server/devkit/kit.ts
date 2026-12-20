// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.9 (chantier D, F20) : kit développeur d'un projet, versionné avec
// l'appliance. Contenu :
// - .scanoria/gitleaks.toml : règles par défaut de gitleaks et exceptions
//   approuvées et non expirées du projet (chemins, règles gitleaks : J5, J8) ;
// - .scanoria/hooks/pre-commit : gitleaks sur les modifications indexées, par
//   l'image épinglée par empreinte (podman ou docker, sans réseau), sinon un
//   gitleaks local de la même version ;
// - .scanoria/bin/scanoria-scan et .scanoria/scan : client CI de l'appliance
//   et son lanceur, avec .scanoria/scanoria.env (adresse, projet, aucun jeton) ;
// - .scanoria/bin/scanoria-mcp et .scanoria/mcp/ (1.4.4, M7) : pont stdio vers
//   le serveur MCP et configurations d'exemple de Claude Code (OAuth, aucun
//   jeton) et de Claude Desktop (jeton à coller, jamais fourni par le kit) ;
// - .scanoria/vscode/ : recommandation SARIF Viewer et réglages sans service en
//   ligne, copiés dans .vscode/ seulement s'ils n'y sont pas déjà ;
// - .scanoria/README.md : installation en trois commandes, FR et EN.
// Aucun secret n'entre dans le kit : ni jeton, ni valeur de secret trouvé.

import { constants } from 'node:fs'
import { open } from 'node:fs/promises'
import { randomBytes } from 'node:crypto'
import { globToRegExp } from '../gates/evaluate'
import type { Queryable } from '../utils/db'

/** Pont stdio MCP installé par l'appliance (1.4.4, M7). */
export const MCP_BRIDGE_FILE = '/usr/share/scanoria/client/scanoria-mcp'

export interface DevkitFile {
  path: string
  content: string
  executable: boolean
}

export interface DevkitInput {
  version: string
  project: { id: string, slug: string }
  consoleUrl: string | null
  gitleaks: { image: string, version: string } | null
  client: string | null
  /** Pont stdio scanoria-mcp (1.4.4) ; absent des appliances qui ne l'ont pas. */
  mcpBridge?: string | null
  caPem: string | null
  exceptions: DevkitException[]
  now: Date
}

export interface DevkitException {
  kind: string
  target: Record<string, unknown>
  expires_on: string
}

const GLOB_RE = /^[\w.*?/+-]{1,300}$/
const RULE_RE = /^[A-Za-z0-9._:-]{1,200}$/
const IMAGE_RE = /^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?(\/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$/
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/
const URL_RE = /^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/
const APP_VERSION_RE = /^[0-9A-Za-z.+-]{1,40}$/

/** Exceptions du projet qui valent pour gitleaks : approuvées, non révoquées, non expirées. */
export async function devkitExceptions(db: Queryable, projectId: string): Promise<DevkitException[]> {
  const { rows } = await db.query<DevkitException>(
    `SELECT kind, target, expires_on::text AS expires_on FROM exceptions
      WHERE project_id = $1 AND status = 'approved' AND decided_at IS NOT NULL
        AND revoked_at IS NULL AND expires_on >= current_date AND kind IN ('path', 'rule')
      ORDER BY kind, expires_on, id`, [projectId])
  return rows
}

function appliesToGitleaks(target: Record<string, unknown>): boolean {
  return target.tool === undefined || target.tool === null || target.tool === 'gitleaks'
}

/** Configuration gitleaks : règles par défaut, règles exclues, chemins exclus. */
export function gitleaksToml(input: Pick<DevkitInput, 'project' | 'version' | 'exceptions'>): string {
  const paths = new Set<string>()
  const rules = new Set<string>()
  for (const e of input.exceptions) {
    if (e.kind === 'path' && typeof e.target.glob === 'string' && GLOB_RE.test(e.target.glob) && appliesToGitleaks(e.target)) {
      // RegExp.source échappe « / » ; inutile pour RE2 (gitleaks).
      paths.add(globToRegExp(e.target.glob).source.replaceAll('\\/', '/'))
    }
    if (e.kind === 'rule' && typeof e.target.rule_id === 'string' && RULE_RE.test(e.target.rule_id) && e.target.tool === 'gitleaks') {
      rules.add(e.target.rule_id)
    }
  }
  const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
  const lines = [
    `# Configuration gitleaks du projet ${input.project.slug}, kit développeur Scanoria ${input.version}.`,
    '# Exceptions approuvées et non expirées dans la console. Ne pas modifier ici :',
    '# demander une exception dans la console, puis télécharger le kit à nouveau.',
    'title = "scanoria"',
    '',
    '[extend]',
    'useDefault = true',
  ]
  if (rules.size) lines.push(`disabledRules = [${[...rules].sort(byText).map(r => JSON.stringify(r)).join(', ')}]`)
  if (paths.size) {
    lines.push('', '[[allowlists]]', 'description = "Exceptions de chemin approuvées dans Scanoria"', 'paths = [')
    for (const p of [...paths].sort(byText)) lines.push(`  '''${p}''',`)
    lines.push(']')
  }
  return `${lines.join('\n')}\n`
}

/** Hook pre-commit : gitleaks sur l'index, image épinglée ou binaire local de même version. */
export function preCommitHook(gitleaks: DevkitInput['gitleaks']): string {
  const image = gitleaks && IMAGE_RE.test(gitleaks.image) ? gitleaks.image : ''
  const version = gitleaks && VERSION_RE.test(gitleaks.version) ? gitleaks.version : ''
  return `#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Hook pre-commit du kit développeur Scanoria (F20) : gitleaks sur les
# modifications indexées, avec la configuration du projet. Image épinglée par
# empreinte, lancée sans réseau ni privilège ; à défaut, gitleaks local de la
# même version. Échec fermé : sans moyen de lancer gitleaks, le commit est
# refusé (contournement explicite : git commit --no-verify).
set -eu
ROOT=$(git rev-parse --show-toplevel)
CONFIG="$ROOT/.scanoria/gitleaks.toml"
IMAGE="${image}"
VERSION="${version}"

engine=""
for e in podman docker; do
  if command -v "$e" >/dev/null 2>&1; then engine=$e; break; fi
done

if [ -n "$engine" ] && [ -n "$IMAGE" ]; then
  if ! "$engine" image inspect "$IMAGE" >/dev/null 2>&1; then
    "$engine" pull "$IMAGE" >/dev/null
  fi
  exec "$engine" run --rm --network=none --read-only --cap-drop=ALL \\
    --security-opt=no-new-privileges \\
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/repo \\
    -v "$ROOT:/repo:ro" -w /repo "$IMAGE" \\
    git --pre-commit --staged --redact --no-banner --config /repo/.scanoria/gitleaks.toml /repo
fi

if command -v gitleaks >/dev/null 2>&1; then
  found=$(gitleaks version 2>/dev/null | sed 's/^v//')
  if [ -n "$VERSION" ] && [ "$found" != "$VERSION" ]; then
    echo "scanoria: gitleaks $found trouvé, $VERSION attendu (found $found, expected $VERSION)." >&2
    exit 1
  fi
  exec gitleaks git --pre-commit --staged --redact --no-banner --config "$CONFIG" "$ROOT"
fi

echo "scanoria: installez podman, docker ou gitleaks $VERSION (install podman, docker or gitleaks $VERSION)." >&2
exit 1
`
}

/** Lanceur du client : lit .scanoria/scanoria.env sans l'exécuter. */
export function scanWrapper(): string {
  return `#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Lanceur du client scanoria-scan du kit développeur (F20). L'adresse et le
# projet viennent de .scanoria/scanoria.env ; le jeton, de SCANORIA_TOKEN dans
# l'environnement (jamais dans le dépôt).
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
get() { sed -n "s/^$1=\\([A-Za-z0-9.:\\/_-]*\\)$/\\1/p" "$DIR/scanoria.env" | head -n 1; }
URL=$(get SCANORIA_URL)
PROJECT=$(get SCANORIA_PROJECT)
if [ -z "$URL" ] || [ -z "$PROJECT" ]; then
  echo "scanoria: .scanoria/scanoria.env incomplet (incomplete)." >&2
  exit 2
fi
if [ -f "$DIR/scanoria-ca.crt" ]; then
  exec "$DIR/bin/scanoria-scan" --url "$URL" --project "$PROJECT" --cacert "$DIR/scanoria-ca.crt" "$@"
fi
exec "$DIR/bin/scanoria-scan" --url "$URL" --project "$PROJECT" "$@"
`
}

export function readme(input: Pick<DevkitInput, 'project' | 'version' | 'gitleaks'>): string {
  const gl = input.gitleaks ? `gitleaks ${input.gitleaks.version}` : 'gitleaks'
  return `# Kit développeur Scanoria / Scanoria developer kit

Projet / project : \`${input.project.slug}\` · Scanoria ${input.version}

## Français

Le kit vérifie l'absence de secret avant chaque commit (${gl}, avec les exceptions du projet) et lance une analyse depuis le poste, comme la CI.

1. \`sh scanoria-devkit.sh\` à la racine du dépôt : écrit les fichiers du kit dans \`.scanoria/\`, et dans \`.vscode/\` s'ils n'y sont pas déjà.
2. \`git config core.hooksPath .scanoria/hooks\` : active le hook pre-commit (si un autre gestionnaire de hooks est utilisé, y appeler \`.scanoria/hooks/pre-commit\`).
3. \`SCANORIA_TOKEN=<jeton du projet> .scanoria/scan --ref "$(git rev-parse --abbrev-ref HEAD)" --wait\` : analyse la branche poussée et rend le verdict du quality gate.

Le jeton se crée dans la console (page du projet, jetons d'API) et ne s'écrit jamais dans le dépôt. Les fichiers \`.scanoria/\` peuvent être versionnés : ils ne contiennent aucun secret. Pour mettre à jour les exceptions, téléchargez le kit à nouveau.

Dans VS Code, l'extension recommandée SARIF Viewer ouvre les rapports SARIF téléchargés depuis la console, sans connexion à un service en ligne.

Claude (serveur MCP de l'appliance) : copiez \`.scanoria/mcp/claude-code.json\` en \`.mcp.json\` à la racine du dépôt, puis tapez \`/mcp\` dans Claude Code et choisissez « Authenticate » : la connexion se fait par OAuth, sans jeton à copier. Pour Claude Desktop, \`.scanoria/mcp/claude-desktop.json\` montre la configuration du pont stdio \`.scanoria/bin/scanoria-mcp\` (Node.js 20 ou plus), avec un jeton MCP personnel créé dans la console (page « Accès MCP »).

## English

The kit checks for secrets before each commit (${gl}, with the project's exceptions) and runs a scan from the workstation, like the CI does.

1. \`sh scanoria-devkit.sh\` at the repository root: writes the kit files to \`.scanoria/\`, and to \`.vscode/\` when they are not already there.
2. \`git config core.hooksPath .scanoria/hooks\`: enables the pre-commit hook (with another hook manager, call \`.scanoria/hooks/pre-commit\` from it).
3. \`SCANORIA_TOKEN=<project token> .scanoria/scan --ref "$(git rev-parse --abbrev-ref HEAD)" --wait\`: scans the pushed branch and returns the quality gate verdict.

Create the token in the console (project page, API tokens); never write it to the repository. The \`.scanoria/\` files can be committed: they hold no secret. Download the kit again to refresh the exceptions.

In VS Code, the recommended SARIF Viewer extension opens SARIF reports downloaded from the console, with no online service.

Claude (the appliance MCP server): copy \`.scanoria/mcp/claude-code.json\` to \`.mcp.json\` at the repository root, then type \`/mcp\` in Claude Code and choose "Authenticate": the connection uses OAuth, with no token to copy. For Claude Desktop, \`.scanoria/mcp/claude-desktop.json\` shows the configuration of the stdio bridge \`.scanoria/bin/scanoria-mcp\` (Node.js 20 or later), with a personal MCP token created in the console ("MCP access" page).
`
}

/**
 * Configuration MCP de Claude Code (fichier .mcp.json du dépôt) : transport
 * HTTP, connexion par OAuth au premier usage (/mcp, « Authenticate »).
 */
export function claudeCodeMcpConfig(url: string): string {
  return `${JSON.stringify({ mcpServers: { scanoria: { type: 'http', url: `${url}/mcp` } } }, null, 2)}\n`
}

/**
 * Configuration locale de Claude Desktop (claude_desktop_config.json) : pont
 * stdio du kit ; le jeton MCP personnel est à coller, le kit n'en contient pas.
 */
export function claudeDesktopMcpConfig(url: string, withCa: boolean): string {
  const env: Record<string, string> = {
    SCANORIA_MCP_URL: `${url}/mcp`,
    SCANORIA_MCP_TOKEN: '<jeton MCP personnel scp_ / personal MCP token>',
  }
  if (withCa) env.SCANORIA_CA_FILE = '<chemin du dépôt / repository path>/.scanoria/scanoria-ca.crt'
  return `${JSON.stringify({
    mcpServers: { scanoria: { command: 'node', args: ['<chemin du dépôt / repository path>/.scanoria/bin/scanoria-mcp'], env } },
  }, null, 2)}\n`
}

/** Fichiers du kit, dans un ordre fixe. */
export function devkitFiles(input: DevkitInput): DevkitFile[] {
  if (!UUID_RE.test(input.project.id) || !SLUG_RE.test(input.project.slug) || !APP_VERSION_RE.test(input.version)) throw new Error('E_DEVKIT_INPUT')
  const url = input.consoleUrl && URL_RE.test(input.consoleUrl) ? input.consoleUrl : ''
  const files: DevkitFile[] = [
    { path: '.scanoria/README.md', content: readme(input), executable: false },
    { path: '.scanoria/gitleaks.toml', content: gitleaksToml(input), executable: false },
    { path: '.scanoria/hooks/pre-commit', content: preCommitHook(input.gitleaks), executable: true },
    {
      path: '.scanoria/scanoria.env',
      content: `# Kit développeur Scanoria ${input.version} : aucun secret ici (no secret here).\nSCANORIA_URL=${url}\nSCANORIA_PROJECT=${input.project.id}\n`,
      executable: false,
    },
    { path: '.scanoria/scan', content: scanWrapper(), executable: true },
    {
      path: '.scanoria/devkit.json',
      content: `${JSON.stringify({
        devkit: 1,
        scanoria: input.version,
        project: input.project.id,
        generated_at: input.now.toISOString().replace(/\.\d{3}Z$/, 'Z'),
        gitleaks: input.gitleaks,
      }, null, 2)}\n`,
      executable: false,
    },
    { path: '.scanoria/vscode/extensions.json', content: `${JSON.stringify({ recommendations: ['MS-SarifVSCode.sarif-viewer'] }, null, 2)}\n`, executable: false },
    {
      path: '.scanoria/vscode/settings.json',
      content: `${JSON.stringify({ 'sarif-viewer.connectToGithubCodeScanning': 'off' }, null, 2)}\n`,
      executable: false,
    },
  ]
  if (input.client) files.push({ path: '.scanoria/bin/scanoria-scan', content: input.client, executable: true })
  if (input.caPem) files.push({ path: '.scanoria/scanoria-ca.crt', content: input.caPem, executable: false })
  if (input.mcpBridge) files.push({ path: '.scanoria/bin/scanoria-mcp', content: input.mcpBridge, executable: true })
  if (url) {
    files.push({ path: '.scanoria/mcp/claude-code.json', content: claudeCodeMcpConfig(url), executable: false })
    if (input.mcpBridge) files.push({ path: '.scanoria/mcp/claude-desktop.json', content: claudeDesktopMcpConfig(url, !!input.caPem), executable: false })
  }
  return files
}

/**
 * Installateur POSIX : écrit chaque fichier du kit (texte cité, aucune
 * expansion), à la racine du dépôt Git courant ; .vscode/ n'est jamais écrasé.
 */
export function installerScript(files: DevkitFile[], version: string): string {
  let delim = ''
  do delim = `SCANORIA_EOF_${randomBytes(8).toString('hex')}`
  while (files.some(f => f.content.split('\n').includes(delim)))
  const out = [
    '#!/bin/sh',
    `# Kit développeur Scanoria ${version} (F20) : sh scanoria-devkit.sh à la racine du dépôt.`,
    '# Scanoria developer kit: run sh scanoria-devkit.sh at the repository root.',
    'set -eu',
    'ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "scanoria: lancer dans un dépôt Git (run inside a Git repository)." >&2; exit 2; }',
    'cd "$ROOT"',
    'umask 022',
  ]
  for (const f of files) {
    if (!/^\.scanoria\/[A-Za-z0-9._/-]+$/.test(f.path) || f.path.includes('..')) throw new Error('E_DEVKIT_PATH')
    const dir = f.path.slice(0, f.path.lastIndexOf('/'))
    out.push(`mkdir -p '${dir}'`, `cat > '${f.path}' <<'${delim}'`, f.content.endsWith('\n') ? f.content.slice(0, -1) : f.content, delim)
    if (f.executable) out.push(`chmod 755 '${f.path}'`)
  }
  out.push(
    'mkdir -p .vscode',
    'for f in extensions.json settings.json; do',
    '  if [ -e ".vscode/$f" ]; then echo "scanoria: .vscode/$f existe déjà, voir .scanoria/vscode/$f (already exists)."; else cp ".scanoria/vscode/$f" ".vscode/$f"; fi',
    'done',
    'echo "scanoria: kit installé (kit installed). Ensuite (next): git config core.hooksPath .scanoria/hooks"',
    '',
  )
  return out.join('\n')
}

/** Fichier lu sans suivre de lien, borné en taille ; null s'il manque ou ne convient pas. */
export async function readSmallFile(path: string, max: number, prefix: string): Promise<string | null> {
  try {
    const fh = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      const st = await fh.stat()
      if (!st.isFile() || st.size > max) return null
      const body = await fh.readFile('utf8')
      return body.startsWith(prefix) ? body : null
    }
    finally {
      await fh.close()
    }
  }
  catch {
    return null
  }
}
