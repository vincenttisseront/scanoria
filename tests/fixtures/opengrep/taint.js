// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Cas annotés des règles de teinte JavaScript (1.2.1, P2) : jamais exécuté.
const fs = require('fs')
const path = require('path')

app.get('/f', (req, res) => {
  // ruleid: scanoria-js-taint-path
  res.sendFile('/srv/' + req.query.name)
})

app.get('/g', (req, res) => {
  // ok: scanoria-js-taint-path
  fs.readFile(path.join('/srv', path.basename(req.query.name)), () => {})
})

app.get('/r', (req, res) => {
  // ruleid: scanoria-js-taint-redirect
  res.redirect(req.query.next)
})

app.get('/home', (req, res) => {
  // ok: scanoria-js-taint-redirect
  res.redirect('/home')
})

app.post('/s', async (req, res) => {
  // ruleid: scanoria-js-taint-ssrf
  res.json(await fetch(req.body.url))
})

app.post('/t', async (req, res) => {
  // ok: scanoria-js-taint-ssrf
  res.json(await fetch('https://api.exemple.test/v1?q=' + encodeURIComponent(req.body.q)))
})

app.post('/u', async (req, res) => {
  // ok: scanoria-js-taint-ssrf
  res.json(await fetch('https://api.exemple.test/v1?q=' + req.body.q))
})

app.get('/r2', (req, res) => {
  // ruleid: scanoria-js-taint-redirect
  res.redirect(302, req.query.next)
})

function render(document) {
  // ok: scanoria-js-taint-redirect
  location.redirect(document.body.dataset.next)
}
