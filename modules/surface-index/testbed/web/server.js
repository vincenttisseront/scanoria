const express = require('express')
const axios = require('axios')

const app = express()
// app.get('/commentee', h) : jamais relevée.
app.get('/', (req, res) => res.send('accueil'))
app.post('/api/upload', (req, res) => res.sendStatus(204))
app.delete('/api/items/:id', (req, res) => res.sendStatus(204))
axios.get('/client-seulement')

app.listen(process.env.PORT || 3000)
