// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10, contrat 58 : trames syslog RFC 5424.
//   <PRI>1 HORODATAGE HÔTE scanoria PROCID MSGID [SD-ID param="valeur"…] BOM MSG
// - PRI = facilité × 8 + gravité ; horodatage RFC 3339 en UTC, à la milliseconde ;
// - HOSTNAME, APP-NAME, PROCID et MSGID en ASCII imprimable, bornés
//   (255, 48, 128 et 32 caractères), « - » s'ils sont vides ou invalides ;
// - SD-ID « scanoria@32473 » (numéro d'entreprise réservé à la documentation,
//   RFC 5612) ; noms de paramètres validés ; valeurs échappées (\, ", ]) ;
// - MSG en UTF-8 précédé du BOM, sur une ligne, sans caractère de contrôle ;
// - taille totale bornée (2 048 octets en UDP, RFC 5426 ; 8 192 sinon) :
//   le message, puis les valeurs, sont coupés à une frontière de caractère.
// Cadrage TCP et TLS par comptage d'octets (RFC 6587, RFC 5425) : « LONGUEUR SP TRAME ».
// Aucune dépendance : le module est aussi chargé seul par tests/b54-supervision.sh.

export const FACILITIES = {
  kern: 0, user: 1, mail: 2, daemon: 3, auth: 4, syslog: 5, lpr: 6, news: 7, uucp: 8, cron: 9,
  authpriv: 10, ftp: 11, local0: 16, local1: 17, local2: 18, local3: 19, local4: 20, local5: 21, local6: 22, local7: 23,
} as const
export type Facility = keyof typeof FACILITIES

export const SEVERITIES = { emerg: 0, alert: 1, crit: 2, err: 3, warning: 4, notice: 5, info: 6, debug: 7 } as const
export type Severity = keyof typeof SEVERITIES

export const SD_ID = 'scanoria@32473'
export const AUDIT_SD_ID = 'scanoria-audit@32473'
export const APP_NAME = 'scanoria'
export const MAX_UDP_BYTES = 2048
export const MAX_STREAM_BYTES = 8192
const BOM = '\uFEFF'

export interface SyslogMessage {
  facility: Facility
  severity: Severity
  /** Instant de l'événement (défaut : maintenant). */
  timestamp?: Date
  hostname: string | null
  procId?: string | number | null
  msgId: string | null
  /** Éléments de données structurées : identifiant, paramètres (valeurs déjà sans secret). */
  sd?: { id: string, params: Record<string, string | number | boolean | null | undefined> }[]
  msg: string
}

/** ASCII imprimable (33 à 126), borné ; « - » sinon. */
export function headerField(v: unknown, max: number): string {
  const s = typeof v === 'number' ? String(v) : typeof v === 'string' ? v : ''
  const clean = s.replace(/[^\x21-\x7E]/g, '').slice(0, max)
  return clean || '-'
}

const SD_NAME_RE = /^[\x21\x23-\x3C\x3E-\x5C\x5E-\x7E]{1,32}$/

/** Valeur d'un paramètre : \, " et ] échappés, contrôles retirés. */
export function escapeSdValue(v: string): string {
  // eslint-disable-next-line no-control-regex
  return v.replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]+/g, ' ').replace(/[\\"\]]/g, m => `\\${m}`)
}

/** Message libre : une ligne, sans caractère de contrôle ni de direction. */
export function cleanMsg(v: string): string {
  // eslint-disable-next-line no-control-regex
  return v.replace(/[\r\n\t\u2028\u2029]+/g, ' ').replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '').trim()
}

/** Coupe une chaîne pour qu'elle tienne en `bytes` octets UTF-8, sans couper un caractère. */
export function truncateUtf8(s: string, bytes: number): string {
  if (Buffer.byteLength(s, 'utf8') <= bytes) return s
  let out = ''
  let n = 0
  for (const ch of s) {
    const b = Buffer.byteLength(ch, 'utf8')
    if (n + b > bytes - 3) break
    out += ch
    n += b
  }
  return `${out}…`
}

function timestamp(d: Date): string {
  return Number.isFinite(d.getTime()) ? d.toISOString() : new Date().toISOString()
}

function sdText(sd: SyslogMessage['sd'], valueMax: number): string {
  if (!sd?.length) return '-'
  return sd.map((e) => {
    const id = SD_NAME_RE.test(e.id) ? e.id : SD_ID
    const params = Object.entries(e.params)
      .filter(([k, v]) => SD_NAME_RE.test(k) && v !== undefined && v !== null)
      .map(([k, v]) => `${k}="${escapeSdValue(truncateUtf8(String(v), valueMax))}"`)
    return `[${[id, ...params].join(' ')}]`
  }).join('')
}

/** Trame RFC 5424 complète (sans cadrage), bornée à maxBytes octets. */
export function formatSyslog(m: SyslogMessage, maxBytes = MAX_STREAM_BYTES): string {
  const pri = FACILITIES[m.facility] * 8 + SEVERITIES[m.severity]
  const head = `<${pri}>1 ${timestamp(m.timestamp ?? new Date())} ${headerField(m.hostname, 255)} ${APP_NAME} ${headerField(m.procId ?? null, 128)} ${headerField(m.msgId, 32)} `
  const msg = cleanMsg(m.msg)
  for (const valueMax of [400, 120, 40]) {
    const sd = sdText(m.sd, valueMax)
    const base = `${head}${sd}`
    const room = maxBytes - Buffer.byteLength(base, 'utf8') - 1 - Buffer.byteLength(BOM, 'utf8')
    if (room < 16) continue
    return msg ? `${base} ${BOM}${truncateUtf8(msg, room)}` : base
  }
  return `${head}- ${BOM}${truncateUtf8(msg, Math.max(16, maxBytes - Buffer.byteLength(head, 'utf8') - 8))}`
}

/** Cadrage par comptage d'octets (TCP, TLS). */
export function octetFrame(frame: string | Buffer): Buffer {
  const body = typeof frame === 'string' ? Buffer.from(frame, 'utf8') : frame
  return Buffer.concat([Buffer.from(`${body.length} `, 'ascii'), body])
}
