// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Cas annotés des règles de teinte étendues (1.6.1, Q1) : jamais exécuté.
import * as cp from 'node:child_process'
import { exec, execFile } from 'node:child_process'
import vm from 'node:vm'

app.get('/c', (req, res) => {
  const host = req.query.host
  // ruleid: scanoria-js-taint-command
  cp.exec('ping ' + host)
  // ruleid: scanoria-js-taint-command
  exec(`ping ${host}`)
  // ok: scanoria-js-taint-command
  execFile('ping', [host])
  // ok: scanoria-js-taint-command
  motif.exec(host)
  // ok: scanoria-js-taint-command
  exec('sleep ' + Number(req.query.n))
})

app.post('/e', (req, res) => {
  // ruleid: scanoria-js-taint-code
  eval(req.body.f) // NOSONAR : faille voulue, jamais exécutée
  // ruleid: scanoria-js-taint-code
  vm.runInNewContext(req.body.f, {}) // NOSONAR : faille voulue, jamais exécutée
})

app.get('/q', async (req, res) => {
  const order = req.query.sort
  // ruleid: scanoria-js-taint-sql
  await db.query(`SELECT * FROM t ORDER BY ${order}`)
  // ok: scanoria-js-taint-sql
  await db.query('SELECT * FROM t WHERE id = $1', [req.query.id])
  // ok: scanoria-js-taint-sql
  await db.query('SELECT * FROM t LIMIT ' + Number(req.query.limit))
})

export default defineEventHandler(async (event) => {
  const body = await readBody(event)
  // ruleid: scanoria-js-taint-sql
  await pool.query("SELECT * FROM t WHERE a = '" + body.a + "'")
})

function show(el) {
  // ruleid: scanoria-js-taint-dom-xss
  el.innerHTML = decodeURIComponent(location.hash.slice(1))
  // ok: scanoria-js-taint-dom-xss
  el.innerHTML = DOMPurify.sanitize(location.hash)
  // ok: scanoria-js-taint-dom-xss
  el.textContent = location.hash
}
