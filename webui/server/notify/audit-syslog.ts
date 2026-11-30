// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10, contrat 58 : flux du journal d'audit vers un canal syslog (option
// « audit » du canal), avec reprise sans doublon après une coupure.
// - Curseur par canal (appliance_settings « notify.syslog_cursor.c_<id> ») :
//   identifiant de la dernière ligne d'audit acceptée par le réseau. Il
//   n'avance qu'après l'écriture effective de chaque trame : une coupure
//   (récepteur arrêté, réseau, redémarrage de la console) reprend à la
//   première ligne non transmise.
// - À l'activation de l'option, le flux part de la ligne d'audit la plus
//   récente : aucun arriéré n'est déversé.
// - Une ligne n'est prise que quelques secondes après son écriture, pour
//   qu'une transaction un peu plus lente ne soit pas sautée. Limite connue :
//   une ligne écrite par une transaction de plus de 5 secondes peut l'être
//   (le curseur suit l'ordre des identifiants).
// - Chaque trame porte l'identifiant de sa ligne (id="…") : le récepteur
//   peut dédoublonner le seul cas restant (arrêt brutal de la console entre
//   l'écriture et l'enregistrement du curseur, un lot au plus).
// - Jamais de secret : les détails passent par redactSecrets (audit) et le
//   masquage de l'IA, et sont bornés.

import type { Queryable } from '../utils/db'
import { redactSecrets } from '../utils/audit'
import { redactText } from '../ai/redact'
import { AUDIT_SD_ID, MAX_STREAM_BYTES, MAX_UDP_BYTES, formatSyslog, octetFrame } from './syslog-format'
import { SyslogConfig, syslogPort } from './native'
import type { sendSyslogFrames, OutboundPolicy, SyslogResult } from './outbound'
import { safeError } from './transport'

export const AUDIT_BATCH = 200
/** Délai avant qu'une ligne d'audit soit transmise (transactions encore ouvertes). */
export const AUDIT_SETTLE_S = 5

export function cursorKey(channelId: string): string {
  return `notify.syslog_cursor.c_${channelId.toLowerCase().replace(/-/g, '_')}`
}

interface AuditRow {
  id: string
  occurred_at: Date
  actor_username: string | null
  actor_type: string
  actor_ip: string | null
  action: string
  target_type: string | null
  target_id: string | null
  outcome: string
  details: Record<string, unknown>
}

function detailsText(d: Record<string, unknown>): string {
  const json = JSON.stringify(redactSecrets(d) ?? {})
  return redactText(json.length > 1500 ? `${json.slice(0, 1500)}…` : json).text
}

export function auditFrame(r: AuditRow, cfg: SyslogConfig, hostname: string | null): string {
  return formatSyslog({
    facility: cfg.facility,
    severity: cfg.severity ?? (r.outcome === 'success' ? 'info' : 'warning'),
    timestamp: r.occurred_at,
    hostname,
    procId: process.pid,
    msgId: 'audit',
    sd: [{
      id: AUDIT_SD_ID,
      params: {
        id: r.id, action: r.action, outcome: r.outcome, actor_type: r.actor_type,
        actor: r.actor_username ?? undefined, ip: r.actor_ip ?? undefined,
        target_type: r.target_type ?? undefined, target_id: r.target_id ?? undefined,
      },
    }],
    msg: `${r.action} ${r.outcome}${r.target_type ? ` ${r.target_type}${r.target_id ? `:${r.target_id}` : ''}` : ''} ${detailsText(r.details)}`,
  }, cfg.transport === 'udp' ? MAX_UDP_BYTES : MAX_STREAM_BYTES)
}

export interface AuditStreamDeps {
  send: typeof sendSyslogFrames
  policy: () => Promise<OutboundPolicy>
  hostname: () => Promise<string | null>
  /** Délai avant transmission (défaut AUDIT_SETTLE_S ; tests seulement). */
  settleSeconds?: number
}

async function readCursor(db: Queryable, channelId: string): Promise<number | null> {
  const v = (await db.query<{ value: unknown }>(`SELECT value FROM appliance_settings WHERE key = $1`, [cursorKey(channelId)])).rows[0]?.value
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null
}

async function writeCursor(db: Queryable, channelId: string, id: number): Promise<void> {
  await db.query(
    `INSERT INTO appliance_settings (key, value, updated_at) VALUES ($1, $2, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, [cursorKey(channelId), JSON.stringify(id)])
}

export interface AuditPass { channels: number, sent: number, errors: number }

/** Une passe : pour chaque canal syslog actif avec l'option audit, transmet les lignes nouvelles. */
export async function auditStreamTick(db: Queryable, deps: AuditStreamDeps): Promise<AuditPass> {
  const res: AuditPass = { channels: 0, sent: 0, errors: 0 }
  const { rows: channels } = await db.query<{ id: string, config: unknown }>(
    `SELECT id::text, config FROM notification_channels WHERE kind = 'syslog' AND enabled AND (config->>'audit')::boolean IS TRUE ORDER BY created_at`)
  if (!channels.length) return res
  const policy = await deps.policy()
  const hostname = await deps.hostname()
  for (const ch of channels) {
    const parsed = SyslogConfig.safeParse(ch.config)
    if (!parsed.success) continue
    res.channels += 1
    let cursor = await readCursor(db, ch.id)
    if (cursor === null) {
      const max = (await db.query<{ id: string | null }>(`SELECT max(id)::text AS id FROM audit_log`)).rows[0]?.id
      await writeCursor(db, ch.id, Number(max ?? 0))
      continue
    }
    const { rows } = await db.query<AuditRow>(
      `SELECT id::text, occurred_at, actor_username, actor_type, host(actor_ip) AS actor_ip, action, target_type, target_id, outcome, details
         FROM audit_log WHERE id > $1 AND occurred_at < now() - make_interval(secs => $2)
        ORDER BY id LIMIT $3`, [cursor, deps.settleSeconds ?? AUDIT_SETTLE_S, AUDIT_BATCH])
    if (!rows.length) continue
    const frames = rows.map(r => Buffer.from(auditFrame(r, parsed.data, hostname), 'utf8'))
    const r: SyslogResult = await deps.send({ host: parsed.data.host, port: syslogPort(parsed.data), transport: parsed.data.transport, ca_pem: parsed.data.ca_pem }, frames, policy, octetFrame)
    if (r.written > 0) {
      cursor = Number(rows[r.written - 1]!.id)
      await writeCursor(db, ch.id, cursor)
      res.sent += r.written
    }
    if (r.error) {
      res.errors += 1
      await db.query(`UPDATE notification_channels SET last_error = $2 WHERE id = $1`, [ch.id, `audit: ${safeError(r.error)}`.slice(0, 500)])
    }
    else {
      await db.query(`UPDATE notification_channels SET last_error = NULL WHERE id = $1 AND last_error LIKE 'audit:%'`, [ch.id])
    }
  }
  return res
}

/** Option audit retirée ou canal supprimé : le curseur est oublié (une réactivation repart de maintenant). */
export async function forgetCursor(db: Queryable, channelId: string): Promise<void> {
  await db.query(`DELETE FROM appliance_settings WHERE key = $1`, [cursorKey(channelId)])
}
