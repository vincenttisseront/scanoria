// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Cas de la règle maison scanoria-js-sql-concat (1.1.13), au format de test
// d'Opengrep et de Semgrep : « ruleid » doit être signalé, « ok » jamais.
// Lancé par tests/b31-sast.sh quand opengrep ou semgrep est installé.
import { query } from './db'
import { pool } from './pool'

const COLS = 'id, name'
const SILENCED_SQL = `exists (select 1 from silences s where s.rule = e.rule)`
const histCols = 'h.id, h.at'
const TABLES = ['a', 'b']
function GW_OF(a: string) { return a + '.gw' }
function ts(col: string) { return `to_char(${col}, 'YYYY')` }
// 1.4.6 : nombre et gabarit de fragments sûrs en capitales.
const MAX_ROWS = 50
const MAX_IDS = 10_000
const LIST_COLS = `id, name,
  ${ts('created_at')}, ${COLS}`

export async function fragments(c: any, w: string[], p: unknown[], spaceId: number, s: any, opts: any, resolved: boolean) {
  // ok: scanoria-js-sql-concat
  await query(`select ${COLS} from dhcp_classes order by name`)
  // ok: scanoria-js-sql-concat
  await query<any>(`select e.id, ${SILENCED_SQL} as silenced from alert_events e`)
  // ok: scanoria-js-sql-concat
  await query(`select ${histCols} from h where h.record_id = $1`, [1])
  // ok: scanoria-js-sql-concat
  await query<any>(`select x from t ${w.length ? 'where ' + w.join(' and ') : ''} order by id desc limit $${p.length}`, p)
  // ok: scanoria-js-sql-concat
  await query<any>(`select * from s ${spaceId ? 'where s.space_id = ' + Math.trunc(spaceId) : ''} order by s.cidr`)
  // ok: scanoria-js-sql-concat
  await query<any>(`select n from (${TABLES.map((t) => `select unnest(tags) x from ${t}`).join(' union all ')}) u`)
  // ok: scanoria-js-sql-concat
  await query("select id from subnets where kind = 'network'" + (s.subnetIds.length ? ' and id = any($1)' : ''), [])
  // ok: scanoria-js-sql-concat
  await query('update a set n = n + 1' + (resolved ? ', r = ($2)' : '') + ' where id = $1', [1])
  // ok: scanoria-js-sql-concat
  await query(`select * from siem_targets where enabled ${opts.only ? 'and id = $1' : ''} order by id`, [])
  // ok: scanoria-js-sql-concat
  await query(`select ${GW_OF('a')} as gw from addresses a`)
  const limit = Math.min(Number(c.limit) || 50, 500)
  // ok: scanoria-js-sql-concat
  await query(`select * from t limit ${limit}`)
  // ok: scanoria-js-sql-concat
  await pool.query(`select ${COLS} from t`)
  // ok: scanoria-js-sql-concat
  await c.db.query(`select ${ts('t.at')}, ${LIST_COLS} from t limit ${MAX_ROWS}`)
  // ok: scanoria-js-sql-concat
  await pool.query(`select * from t where n < ${MAX_IDS}`)
  // ok: scanoria-js-sql-concat
  await pool.query(`select * from t limit ${MAX_ROWS + 1}`)
  // ok: scanoria-js-sql-concat
  await pool.query(`select * from t ${w.length ? `WHERE ${w.join(' AND ')}` : ''} limit 5`, p)
}

export async function values(c: any, req: any, ok: boolean) {
  const name = c.req.query('name')
  // ruleid: scanoria-js-sql-concat
  await query(`select * from users where name = '${name}'`)
  // ruleid: scanoria-js-sql-concat
  await query("select * from users where name = '" + req.body.name + "'")
  // ruleid: scanoria-js-sql-concat
  await pool.query(`select * from users where id = ${req.query.id}`)
  // ruleid: scanoria-js-sql-concat
  await query(`select ${COLS} from t where n = '${name}'`)
  const order = c.req.query('order')
  // ruleid: scanoria-js-sql-concat
  await query('select * from t order by ' + order)
  // ruleid: scanoria-js-sql-concat
  await query(order + ' desc')
  const frag = `where n = '${name}'`
  // ruleid: scanoria-js-sql-concat
  await query(`select * from t ${frag}`)
  const SORT = req.query.sort
  // ruleid: scanoria-js-sql-concat
  await query('select * from t order by ' + SORT)
  // ruleid: scanoria-js-sql-concat
  await query(`select * from t order by ${req.query.cols.join(', ')}`)
  // ruleid: scanoria-js-sql-concat
  await query(`select * from t where ${req.body.evil + (ok ? 'a' : 'b')}`)
  // ruleid: scanoria-js-sql-concat
  await query(`select * from t limit ${Number(req.query.a) + String(req.body.x)}`)
  const BAD_COLS = `id, ${req.query.col}`
  // ruleid: scanoria-js-sql-concat
  await pool.query(`select ${BAD_COLS} from t`)
  // ruleid: scanoria-js-sql-concat
  await pool.query(`select ${ts(req.query.col)} from t`)
  // ruleid: scanoria-js-sql-concat
  await pool.query(`select * from t where id = ${c.req.query('id')}`)
  // ruleid: scanoria-js-sql-concat
  await pool.query(`select * from t ${ok ? `WHERE n = '${req.query.n}'` : ''}`)
  // ruleid: scanoria-js-sql-concat
  await pool.query(`select * from t limit ${MAX_ROWS + req.query.n}`)
}
