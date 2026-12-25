// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Entrée dans un fichier, puits dans un autre (1.5.1, Q1) : jamais exécuté.
const { load, count } = require('./files')

app.get('/f', (req, res) => {
  const name = req.query.name
  res.send(load(name))
})
app.get('/n', (req, res) => res.send(count(Number(req.query.n))))
