// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Entrée dans un fichier, puits dans un autre (1.5.1, Q1) : jamais exécuté.
const fs = require('fs')

function load(name) {
  const file = '/srv/' + name
  // flow: interfile/js/app.js:7
  // ruleid: scanoria-js-taint-path
  return fs.readFileSync(file)
}
function count(n) {
  // ok: scanoria-js-taint-path
  return fs.readFileSync('/srv/' + n)
}
module.exports = { load, count }
