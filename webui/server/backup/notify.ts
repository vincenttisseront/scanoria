// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Notification « backup.failed » (1.0, chantier C ; événement ajouté par le
// chantier D) : une par sauvegarde en échec, dédupliquée par exécution. Les
// faits sont des valeurs simples, sans secret ni chemin de clé : nom de la
// destination, type, déclencheur et code d'erreur seulement (jamais le
// message du helper, qui peut nommer un serveur ou un chemin).

import type { Queryable } from '../utils/db'
import { notify } from '../notify'
import type { NotifyEvent } from '../notify/render'

const CODE_RE = /^(E_[A-Z0-9_]{1,60})\b/

export function errorCode(error: string | null): string | null {
  return error ? CODE_RE.exec(error)?.[1] ?? null : null
}

/** Signale les sauvegardes en échec des dernières 24 heures (déjà signalées : ignorées par la déduplication). */
export async function notifyBackupFailures(db: Queryable, now: Date = new Date()): Promise<number> {
  const { rows } = await db.query<{ id: string, name: string, kind: string, trigger: string, error: string | null, finished_at: Date | null }>(
    `SELECT r.id::text, d.name, d.kind, r.trigger, r.error, r.finished_at
       FROM backup_runs r JOIN backup_destinations d ON d.id = r.destination_id
      WHERE r.status = 'failed' AND coalesce(r.finished_at, r.created_at) > $1::timestamptz - interval '24 hours'
      ORDER BY r.finished_at NULLS LAST LIMIT 50`, [now.toISOString()])
  let sent = 0
  for (const r of rows) {
    sent += await notify(db, {
      // L'événement vient du chantier D (#142) ; tant qu'il n'est pas fusionné, notify() l'ignore.
      event: 'backup.failed' as NotifyEvent,
      dedupKey: `backup.failed:${r.id}`,
      occurredAt: r.finished_at ?? undefined,
      data: {
        title: `backup ${r.name} failed`,
        facts: { destination: r.name, kind: r.kind, trigger: r.trigger, code: errorCode(r.error) },
        link: '/backups',
      },
    })
  }
  return sent
}
