// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T9 (1.6.18) : version en ligne comparée aux releases du projet. Ici : releases
// connues et leur verdict, fichiers publics de chacune, fichiers à demander à
// l'application, réglage de l'adresse. Le jugement est dans shared/online-version.ts.

import type { Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { UUID_V4_RE } from '#shared/schemas'
import { judgeVersion, parseVersion, servedAt, type KnownRelease, type ReleaseStatus, type VersionSource, type VersionState, type VersionVerdict } from '#shared/online-version'
import type { ScanJob } from '../scans/contract'
import { DastError, assertHumanRole, getDastTarget } from '../dast/targets'
import { compareTags } from '../release/compare'
import { lastFact, type FactSource } from './facts'

const MAX_RELEASES = 200
/** Releases dont les fichiers publics sont comparés, les plus récentes. */
const COMPARED = 20
const MAX_FILES = 40
const FILE_RE = /^[A-Za-z0-9._~@+/-]{1,280}$/
const BLOB_RE = /^[0-9a-f]{40}$/

/** Fichiers publics d'une release, lus dans la sortie de surface-index ; ce qui n'a pas la forme attendue est écarté. */
export async function recordPublicFiles(db: Queryable, projectId: string, commit: string, sarif: unknown): Promise<void> {
  const run = (sarif as { runs?: { properties?: Record<string, { files?: unknown }> }[] } | null)?.runs?.[0]
  const raw = run?.properties?.['scanoria/public']?.files
  if (!Array.isArray(raw)) return
  const files = raw.slice(0, 300).filter((f): f is [string, string] =>
    Array.isArray(f) && f.length === 2 && typeof f[0] === 'string' && FILE_RE.test(f[0]) && typeof f[1] === 'string' && BLOB_RE.test(f[1]))
  await db.query(
    `INSERT INTO release_public_files (project_id, commit_sha, files) VALUES ($1, $2, $3::jsonb)
     ON CONFLICT (project_id, commit_sha) DO UPDATE SET files = EXCLUDED.files`, [projectId, commit, JSON.stringify(files)])
}

interface ReleaseRow { tag: string, commit_sha: string, scan_id: string | null, verdict: string | null, at: Date | null, files: [string, string][] | null }

/** Releases connues du projet, de la plus récente à la plus ancienne (ordre des versions). */
export async function knownReleases(db: Queryable, projectId: string): Promise<KnownRelease[]> {
  const { rows } = await db.query<ReleaseRow>(
    `SELECT rc.tag, rc.commit_sha, s.id::text AS scan_id, s.verdict, s.finished_at AS at
       FROM release_candidates rc
       LEFT JOIN scans s ON s.id = rc.scan_id AND s.status = 'done' AND s.verdict IS NOT NULL
      WHERE rc.project_id = $1 ORDER BY rc.seen_at DESC LIMIT ${MAX_RELEASES}`, [projectId])
  rows.sort((a, b) => compareTags(b.tag, a.tag))
  const commits = rows.slice(0, COMPARED).map(r => r.commit_sha)
  const files = await db.query<{ commit_sha: string, files: [string, string][] }>(
    'SELECT commit_sha, files FROM release_public_files WHERE project_id = $1 AND commit_sha = ANY($2::text[])', [projectId, commits])
  const byCommit = new Map(files.rows.map(f => [f.commit_sha, f.files]))
  const status = (r: ReleaseRow): ReleaseStatus => r.verdict === null ? 'unscanned' : r.verdict === 'passed' ? 'accepted' : 'refused'
  return rows.map(r => ({ tag: r.tag, commit: r.commit_sha, status: status(r), scan_id: r.scan_id, at: r.at?.toISOString() ?? null, files: byCommit.get(r.commit_sha) ?? null }))
}

export async function versionSourceOf(db: Queryable, targetId: string): Promise<VersionSource | null> {
  const { rows } = await db.query<VersionSource>('SELECT path, json_key AS key FROM dast_version_sources WHERE target_id = $1', [targetId])
  return rows[0] ?? null
}

/** Bloc version de la tâche : d'abord les fichiers qui changent d'une release à l'autre, ce sont eux qui les distinguent. */
export async function versionToCheck(db: Queryable, projectId: string, targetId: string): Promise<NonNullable<ScanJob['dast']>['version']> {
  const releases = await knownReleases(db, projectId)
  const blobs = new Map<string, Set<string>>()
  for (const r of releases) for (const [path, blob] of r.files ?? []) blobs.set(path, (blobs.get(path) ?? new Set()).add(blob))
  const files = [...blobs].sort((a, b) => b[1].size - a[1].size).flatMap(([path]) => {
    const urls = servedAt(path)
    return urls.length ? [urls] : []
  }).slice(0, MAX_FILES)
  const source = await versionSourceOf(db, targetId)
  return { files, ...(source ? { source: { path: source.path, ...(source.key ? { key: source.key } : {}) } } : {}) }
}

/** Dernière version relevée, jugée avec les releases d'aujourd'hui ; null : jamais relevée. */
export async function versionOf(db: Queryable, targetId: string, projectId: string | null): Promise<(VersionVerdict & FactSource & { complete: boolean }) | null> {
  const fact = projectId ? await lastFact(db, targetId, 'version') : null
  if (!fact || !projectId) return null
  const { scan_id, scan_number, at, complete } = fact
  return { ...judgeVersion(fact, await knownReleases(db, projectId)), scan_id, scan_number, at, complete }
}

/** Ce qu'un test a de neuf à dire sur la version ; une situation déjà vue au test précédent n'est pas répétée. */
export async function versionNews(db: Queryable, targetId: string, projectId: string, scanId: string): Promise<{ state: VersionState, tag: string } | null> {
  const { rows } = await db.query<{ id: string, data: unknown }>(
    `SELECT s.id::text, f.data FROM dast_facts f JOIN scans s ON s.id = f.scan_id
      WHERE s.dast_target_id = $1 AND f.kind = 'version' AND (s.queued_at, s.number) <= (SELECT queued_at, number FROM scans WHERE id = $2)
      ORDER BY s.queued_at DESC, s.number DESC LIMIT 2`, [targetId, scanId])
  const report = rows[0]?.id === scanId ? parseVersion(rows[0].data) : null
  if (!report) return null
  const releases = await knownReleases(db, projectId)
  const now = judgeVersion(report, releases)
  const prior = rows[1] ? parseVersion(rows[1].data) : null
  const before = prior ? judgeVersion(prior, releases) : null
  // Une version plus ancienne n'est signalée que si elle vient d'arriver : un déploiement qui attend est normal.
  if (!['refused', 'modified', ...(before ? ['older'] : [])].includes(now.state)) return null
  if (before?.state === now.state && before.release?.tag === now.release?.tag && before.changed.join() === now.changed.join()) return null
  return { state: now.state, tag: now.release?.tag ?? '' }
}

/** Adresse où lire la version ; null : l'appliance la cherche seule. */
export async function setVersionSource(db: Queryable, targetId: string, source: VersionSource | null, actor: AuditActor): Promise<VersionSource | null> {
  const person = await assertHumanRole(db, actor.userId, 'operator')
  const target = UUID_V4_RE.test(targetId) ? await getDastTarget(db, targetId) : null
  if (!target || target.state === 'removed') throw new DastError('E_NOT_FOUND')
  const previous = await versionSourceOf(db, targetId)
  if (source) {
    await db.query(
      `INSERT INTO dast_version_sources (target_id, path, json_key, updated_by) VALUES ($1, $2, $3, $4)
       ON CONFLICT (target_id) DO UPDATE SET path = EXCLUDED.path, json_key = EXCLUDED.json_key, updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [targetId, source.path, source.key, person.id])
  }
  else {
    await db.query('DELETE FROM dast_version_sources WHERE target_id = $1', [targetId])
  }
  await writeAudit(db, {
    actor, action: 'dast.version-source.update', outcome: 'success', targetType: 'dast-target', targetId, details: { target: target.name, source, previous },
  })
  return source
}
