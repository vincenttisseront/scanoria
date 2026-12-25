// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Courtier du navigateur confiné (1.1, contrat 60) : seule porte d'un agent
// DAST par IA vers un Chromium sans tête.
//
// Le courtier tourne dans un conteneur compagnon jetable, distinct du
// conteneur de l'agent : réseau « target » seulement (la cible épinglée de
// l'analyse, triplets nftables, --dns=none), jamais le relais IA. L'agent,
// lui, n'a que le relais. Les deux ne se parlent que par la socket Unix
// SCANORIA_BROWSER_DIR/broker.sock, sur un répertoire propre à l'analyse :
// aucun conteneur ne voit à la fois la cible et le modèle.
//
// Protocole : une requête JSON par ligne, une réponse JSON par ligne,
// {"action": "...", ...} → {"ok": true, ...} ou {"ok": false, "error": "..."}.
// Vocabulaire fermé (ACTIONS ci-dessous) ; jamais d'évaluation de JavaScript
// fourni par l'agent, de téléversement, de lecture de fichiers, ni de sortie
// de l'origine de la cible.
//
// Garde-fous dans le navigateur, en plus du réseau :
//   - toute requête (pages, ressources, fetch, WebSocket) hors de l'origine de
//     la cible est abandonnée et comptée ; seuls http et https sont permis ;
//   - service workers bloqués, téléchargements refusés, fenêtres surgissantes
//     fermées, boîtes de dialogue fermées (leur texte est gardé comme
//     observation : preuve d'une injection de script) ;
//   - l'en-tête d'authentification de la cible (SCANORIA_DAST_AUTH_HEADER)
//     est ajouté par le courtier et jamais rendu : sa valeur est masquée dans
//     toute réponse, et une requête « http » ne peut pas le remplacer ;
//   - compte de test (SCANORIA_DAST_LOGIN, 1.6.7, login.cjs) : connexion faite au
//     démarrage, avant l'agent ; identifiant, mot de passe et session sont
//     masqués partout, et les liens de déconnexion ne sont jamais suivis ;
//   - journal broker.log : action, réussite, chemin ; jamais de contenu.
'use strict'

const fs = require('node:fs')
const net = require('node:net')
const os = require('node:os')
const path = require('node:path')
const { parseLogin, login, isLogout } = require('./login.cjs')

const DIR = process.env.SCANORIA_BROWSER_DIR || '/run/scanoria-browser'
const SOCKET = path.join(DIR, 'broker.sock')
// Journal hors du répertoire partagé avec l'agent : il ne peut pas le réécrire.
const LOG = path.join(process.env.SCANORIA_BROWSER_LOG_DIR || DIR, 'broker.log')
const MAX_LINE = 256 * 1024
// 1.1.43 : captures d'écran par étape, écrites par le courtier seul (jamais par l'agent ni envoyées au
// modèle), dans le répertoire du journal, hors du répertoire partagé ; nombre et taille bornés.
const SHOTS_DIR = path.join(process.env.SCANORIA_BROWSER_LOG_DIR || DIR, 'shots')
const MAX_SHOTS = boundedInt(process.env.SCANORIA_BROWSER_MAX_SHOTS, 80, 0, 500)
const SHOT_QUALITY = 45
const SHOT_MAX_BYTES = 1024 * 1024
// Actions qui changent la page : une capture après chacune.
const SHOT_MASK = 'input, textarea, select, [contenteditable]:not([contenteditable="false"])'
const SHOT_ACTIONS = new Set(['goto', 'back', 'click', 'select', 'press'])
// Origine d'une action, déclarée par l'agent : seulement pour le journal, sans effet sur le contrôle.
const ORIGINS = new Set(['explore', 'probe', 'model'])
// 1.1.44 : détail d'une étape pour le journal (élément visé, valeur envoyée, statut, boîte de dialogue,
// nature de la sonde, raison donnée par le modèle). Nature et raison viennent de l'agent : texte affiché,
// jamais interprété. Tout passe par le masquage de l'authentification de la cible.
const KINDS = new Set(['explore', 'headers', 'xss', 'xss-stored', 'sql', 'sql-baseline', 'redirect', 'model'])
const DETAIL_MAX = { target: 160, value: 300, url: 300, dialog: 120, note: 200, error: 160 }
const MAX_PENDING = 8
const MAX_ACTIONS = boundedInt(process.env.SCANORIA_BROWSER_MAX_ACTIONS, 2000, 1, 100000)
const ACTION_TIMEOUT_MS = boundedInt(process.env.SCANORIA_BROWSER_ACTION_TIMEOUT_MS, 15000, 1000, 120000)
const SNAPSHOT_MAX = 24000
const ELEMENTS_MAX = 150
const TEXT_MAX = 4000
const HTTP_BODY_MAX = 64 * 1024
const HTTP_READ_MAX = 32 * 1024
const RING = 200
const KEYS = new Set(['Enter', 'Tab', 'Escape', 'ArrowDown', 'ArrowUp', 'ArrowLeft', 'ArrowRight', 'Space', 'Backspace'])
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
const HEADER_RE = /^[A-Za-z0-9-]{1,64}$/
// En-têtes qu'une requête « http » ne fixe jamais : authentification posée par
// le courtier, connexion, mandataires, et tout ce qui ferait sortir de la cible.
const FORBIDDEN_HEADERS = new Set(['authorization', 'proxy-authorization', 'host', 'connection', 'content-length',
  'transfer-encoding', 'upgrade', 'te', 'trailer', 'keep-alive', 'forwarded', 'x-forwarded-for',
  'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip'])
const INTERACTIVE = 'a[href], button, input, select, textarea, summary, [role=button], [role=link], [role=tab], '
  + '[role=menuitem], [role=checkbox], [onclick], [contenteditable=true]'

function boundedInt(v, dflt, lo, hi) {
  const n = Number.parseInt(v || '', 10)
  return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : dflt
}

class Refused extends Error {}

// --------------------------------------------------------------------------
// Cible et périmètre
// --------------------------------------------------------------------------

function parseTarget(raw) {
  let u
  try { u = new URL(String(raw || '')) }
  catch { throw new Refused('SCANORIA_DAST_URL is not a valid URL') }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Refused('target must be http or https')
  if (u.username || u.password) throw new Refused('target URL must not carry credentials')
  return u
}

function makeScope(target) {
  const origin = target.origin
  return function inScope(raw) {
    let u
    try { u = new URL(String(raw)) }
    catch { return false }
    if (u.protocol === 'ws:' || u.protocol === 'wss:') {
      u = new URL(String(raw).replace(/^ws/i, 'http'))
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false
    if (u.username || u.password) return false
    return u.origin === origin
  }
}

function parseAuth(raw) {
  if (!raw) return null
  const i = raw.indexOf(':')
  if (i <= 0) throw new Refused('SCANORIA_DAST_AUTH_HEADER must be "Name: value"')
  const name = raw.slice(0, i).trim()
  const value = raw.slice(i + 1).trim()
  if (!HEADER_RE.test(name) || !value || /[\r\n]/.test(value)) throw new Refused('invalid authentication header')
  return { name, value }
}

// Masquage de toute valeur secrète dans une réponse (texte brut et forme JSON).
function makeRedactor(secrets) {
  const list = []
  for (const s of secrets) {
    if (!s || s.length < 4) continue
    list.push(s)
    const j = JSON.stringify(s).slice(1, -1)
    if (j !== s) list.push(j)
  }
  list.sort((a, b) => b.length - a.length)
  return text => list.reduce((t, s) => t.split(s).join('***'), text)
}

// Chemin seul pour le journal : la requête peut porter ce que l'agent a saisi.
// Un segment qui ressemble à un jeton (long, ou chiffres et lettres mêlés sur
// 16 caractères ou plus) est remplacé par « … » : /reset/<jeton> → /reset/…
function logPath(raw) {
  try {
    return new URL(String(raw)).pathname.split('/')
      .map(seg => (seg.length > 40 || (seg.length >= 16 && /[0-9]/.test(seg) && /[A-Za-z]/.test(seg)) ? '…' : seg))
      .join('/').slice(0, 200)
  }
  catch { return '' }
}

// Adresse demandée pour le journal : chemin masqué comme logPath, requête gardée (elle porte la charge
// d'une sonde). Relative pour la cible ; origine en tête pour une autre origine (refusée), schéma seul
// pour une adresse qui n'est pas http(s).
function logUrl(raw, base) {
  try {
    const u = new URL(String(raw), base)
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return `${u.protocol}…`
    const rel = logPath(u.href) + maskQuery(u.search)
    return (u.origin === base.origin ? rel : u.origin + rel).slice(0, DETAIL_MAX.url)
  }
  catch { return '' }
}

// Secrets courants dans le détail : un lien de la page peut porter un jeton (le courtier le suit, il ne
// le journalise jamais), un corps de requête un mot de passe. Les paramètres et clés JSON au nom sensible
// sont masqués, puis les jetons de forme connue. Masquage fait sur un texte déjà borné (MASK_INPUT_MAX).
const SENSITIVE_NAME_RE = /token|secret|passw|pwd|jwt|auth|session|sid|key|sig|code|cred|cookie/i
const SECRET_TOKEN_RE = /\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_\w{20,255}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,255}|sk-[A-Za-z0-9_-]{20,255}|eyJ[\w-]{8,1024}\.[\w-]{8,1024}\.[\w-]{0,1024})/g
const MASK_INPUT_MAX = 2000

function sensitiveName(raw) {
  let name = raw
  try { name = decodeURIComponent(raw.replace(/\+/g, ' ')) }
  catch { /* nom mal encodé : tel quel */ }
  return SENSITIVE_NAME_RE.test(name)
}

// Paramètres « nom=valeur » séparés par & ou ; (requête d'adresse, corps de formulaire).
function maskPairs(text) {
  return text.split(/([&;])/).map((part) => {
    const i = part.indexOf('=')
    return i > 0 && sensitiveName(part.slice(0, i).replace(/^\?/, '')) ? `${part.slice(0, i)}=***` : part
  }).join('')
}

function maskQuery(search) {
  return search ? `?${maskPairs(search.slice(1))}` : ''
}

function maskJson(v, depth = 0) {
  if (depth > 20 || v === null || typeof v !== 'object') return v
  if (Array.isArray(v)) return v.map(x => maskJson(x, depth + 1))
  // Nouvel objet construit d'entrées (Object.fromEntries) : aucune propriété écrite sous un nom venu de
  // la requête (__proto__ compris) sur un objet existant.
  return Object.fromEntries(Object.entries(v).map(([k, x]) =>
    [k, SENSITIVE_NAME_RE.test(k) && typeof x !== 'object' ? '***' : maskJson(x, depth + 1)]))
}

// Corps d'une requête HTTP : JSON ou formulaire, clés sensibles masquées ; autre texte tel quel.
function maskBody(body) {
  const t = body.trim()
  if (t.startsWith('{') || t.startsWith('[')) {
    try { return JSON.stringify(maskJson(JSON.parse(t))) }
    catch { /* pas du JSON : masqué comme du texte */ }
  }
  return /^[^\s=&]{1,200}=/.test(t) ? maskPairs(t) : body
}

const maskSecrets = v => v.slice(0, MASK_INPUT_MAX).replace(SECRET_TOKEN_RE, '***')
// Caractères de contrôle et de mise en forme bidirectionnelle (affichage trompeur) retirés.
const UNSAFE_CHARS_RE = /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]+/g

const clip = (v, max) => (typeof v === 'string' && v ? v.replace(UNSAFE_CHARS_RE, ' ').slice(0, max) : undefined)

function pathOf(raw) {
  try {
    const u = new URL(String(raw))
    return (u.pathname + u.search).slice(0, 300)
  }
  catch { return '' }
}

// --------------------------------------------------------------------------
// Navigateur
// --------------------------------------------------------------------------

function loadPlaywright() {
  for (const name of ['playwright-core', 'playwright']) {
    try { return require(name) }
    catch { /* nom suivant */ }
  }
  throw new Refused('playwright-core is not installed in the module image')
}

const LAUNCH_ARGS = [
  // Le conteneur compagnon est le bac à sable (§ 6.4 : utilisateur non root,
  // --cap-drop=ALL, sans espace de noms utilisateur) : celui de Chromium ne
  // peut pas s'y créer.
  '--no-sandbox',
  '--disable-dev-shm-usage',
  '--disable-extensions',
  '--disable-background-networking',
  '--disable-component-update',
  '--disable-default-apps',
  '--disable-sync',
  '--disable-domain-reliability',
  '--disable-client-side-phishing-detection',
  '--disable-breakpad',
  '--no-first-run',
  '--no-default-browser-check',
  '--no-pings',
  '--metrics-recording-only',
  '--password-store=basic',
  '--use-mock-keychain',
  '--disable-features=Translate,OptimizationHints,MediaRouter,InterestFeedContentSuggestions,AutofillServerCommunication',
]

class Broker {
  constructor(env) {
    this.target = parseTarget(env.SCANORIA_DAST_URL)
    this.inScope = makeScope(this.target)
    this.auth = parseAuth(env.SCANORIA_DAST_AUTH_HEADER || '')
    this.login = parseLogin(env.SCANORIA_DAST_LOGIN || '')
    this.secrets = this.auth ? [this.auth.value, `${this.auth.name}: ${this.auth.value}`] : []
    if (this.login) this.secrets.push(this.login.password, this.login.username)
    this.redact = makeRedactor(this.secrets)
    this.session = null
    this.executable = env.SCANORIA_BROWSER_EXECUTABLE || undefined
    this.actions = 0
    this.shots = 0
    this.blocked = []
    this.blockedTotal = 0
    this.dialogs = []
    this.requests = []
    this.elements = []
  }

  async start() {
    const pw = loadPlaywright()
    // Répertoire privé (0700) du navigateur, sous le /tmp jetable du conteneur.
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'scanoria-browser-'))
    this.browser = await pw.chromium.launch({
      headless: true, executablePath: this.executable, args: LAUNCH_ARGS, chromiumSandbox: false,
      env: { HOME: home, TMPDIR: home },
    })
    const headers = this.auth ? { [this.auth.name]: this.auth.value } : {}
    this.context = await this.browser.newContext({
      // L'adresse de la cible est épinglée par le pare-feu et --add-host : le
      // certificat de la recette éphémère (jetable, souvent autosigné) n'apporte
      // rien de plus ici, et rien d'autre que la cible n'est joignable.
      ignoreHTTPSErrors: true,
      serviceWorkers: 'block',
      acceptDownloads: false,
      extraHTTPHeaders: headers,
      permissions: [],
      locale: 'en-US',
    })
    await this.context.route('**/*', route => this.onRoute(route))
    // Sans routeWebSocket, les WebSocket échapperaient au filtre d'origine : refus de démarrer.
    if (typeof this.context.routeWebSocket !== 'function') throw new Refused('playwright-core too old: WebSocket routing missing')
    await this.context.routeWebSocket(/.*/, ws => {
      if (this.inScope(ws.url())) ws.connectToServer()
      else { this.block(ws.url()); ws.close() }
    })
    this.context.on('page', p => { if (this.page && p !== this.page) p.close().catch(() => {}) })
    this.page = await this.context.newPage()
    this.page.setDefaultTimeout(ACTION_TIMEOUT_MS)
    this.page.setDefaultNavigationTimeout(ACTION_TIMEOUT_MS)
    this.page.on('dialog', d => {
      this.push(this.dialogs, { type: d.type(), message: String(d.message()).slice(0, 500) }, 50)
      d.dismiss().catch(() => {})
    })
    this.page.on('response', r => {
      const req = r.request()
      this.push(this.requests, { method: req.method(), path: pathOf(r.url()), status: r.status(),
        type: req.resourceType() }, RING)
    })
  }

  push(list, item, max) {
    list.push(item)
    if (list.length > max) list.splice(0, list.length - max)
  }

  block(url) {
    let where = '?'
    try { where = new URL(String(url)).protocol === 'data:' ? 'data:' : new URL(String(url)).origin }
    catch { /* gardé « ? » */ }
    this.blockedTotal += 1
    this.push(this.blocked, where.slice(0, 200), 50)
  }

  async onRoute(route) {
    const url = route.request().url()
    if (!this.inScope(url)) {
      this.block(url)
      return route.abort('blockedbyclient')
    }
    if (this.session && isLogout(url)) return route.abort('blockedbyclient')
    // Redirections : le navigateur les suivrait sans repasser ici. La requête
    // est donc faite par le courtier sans les suivre ; une redirection vers la
    // cible est rendue telle quelle (le navigateur la suit et elle repasse
    // ici), une redirection hors de la cible est abandonnée.
    let resp
    try { resp = await route.fetch({ maxRedirects: 0 }) }
    catch { return route.abort('failed').catch(() => {}) }
    const status = resp.status()
    if (status >= 300 && status < 400) {
      const loc = resp.headers().location
      if (loc) {
        let next
        try { next = new URL(loc, url).href }
        catch { next = '' }
        if (!this.inScope(next)) {
          this.block(next || loc)
          return route.abort('blockedbyclient')
        }
      }
      // Rendue sans corps : Chromium abandonne la navigation si la redirection
      // est rendue telle quelle ({ response }).
      const headers = {}
      for (const [k, v] of Object.entries(resp.headers())) {
        if (!['content-length', 'content-encoding', 'transfer-encoding'].includes(k)) headers[k] = v
      }
      return route.fulfill({ status, headers, body: '' })
    }
    return route.fulfill({ response: resp })
  }

  /** Connexion du compte de test ; l'agent n'en voit que l'état, jamais les identifiants ni la session. */
  async connect() {
    if (!this.login) return null
    const res = await login(this, this.login)
    this.session = { state: res.state, reason: res.reason || null, probe: res.probe || null, checks: 0 }
    if (res.header) {
      this.secrets.push(res.header.value)
      for (const part of res.header.value.split(/;\s*/)) {
        const v = part.slice(part.indexOf('=') + 1)
        if (v.length >= 8) this.secrets.push(v)
      }
      this.redact = makeRedactor(this.secrets)
    }
    this.requests = []
    this.dialogs = []
    return res
  }

  /** Session encore ouverte ? vrai, faux, ou null si l'application n'offre rien pour le vérifier. */
  async sessionOpen() {
    const probe = this.session && this.session.probe
    if (!probe) return null
    const r = await this.context.request.fetch(new URL(probe.path, this.target).href, { method: 'GET', maxRedirects: 0,
      timeout: ACTION_TIMEOUT_MS, failOnStatusCode: false, ignoreHTTPSErrors: true })
    this.session.checks += 1
    if (r.status() >= 500 || r.status() === 429) return null
    return r.status() === 200 && (probe.kind !== 'marker' || (await r.body()).toString('utf8').includes(this.login.marker))
  }

  async stop() {
    try { await this.browser?.close() }
    catch { /* déjà fermé */ }
  }

  // ----------------------------------------------------------------------
  // Actions
  // ----------------------------------------------------------------------

  async handle(req) {
    if (!req || typeof req !== 'object' || Array.isArray(req)) throw new Refused('request must be a JSON object')
    if (typeof req.action !== 'string' || !Object.hasOwn(ACTIONS, req.action)) throw new Refused('unknown action')
    const fn = ACTIONS[req.action]
    if (this.actions >= MAX_ACTIONS) throw new Refused('action budget exhausted')
    this.actions += 1
    return fn.call(this, req)
  }

  /**
   * Capture JPEG de la page après une action ; nom du fichier ou null. Tous
   * les champs de saisie (input, textarea, select, contenteditable) sont
   * masqués : ce que l'agent tape n'apparaît jamais sur une capture.
   */
  async shot() {
    if (this.shots >= MAX_SHOTS) return null
    try {
      const buf = await this.page.screenshot({ type: 'jpeg', quality: SHOT_QUALITY, timeout: ACTION_TIMEOUT_MS,
        animations: 'disabled', caret: 'hide', mask: [this.page.locator(SHOT_MASK)] })
      if (!buf || buf.length > SHOT_MAX_BYTES) return null
      fs.mkdirSync(SHOTS_DIR, { recursive: true, mode: 0o700 })
      this.shots += 1
      const name = `${String(this.shots).padStart(4, '0')}.jpg`
      // Écrite sous un nom temporaire puis renommée : le runner, qui relève les captures en direct,
      // ne voit jamais une capture à moitié écrite.
      const tmp = path.join(SHOTS_DIR, `.${name}.tmp`)
      fs.writeFileSync(tmp, buf, { mode: 0o600, flag: 'wx' })
      fs.renameSync(tmp, path.join(SHOTS_DIR, name))
      return name
    }
    catch { return null }
  }

  status(extra) {
    return Object.assign({ url: this.page.url(), path: pathOf(this.page.url()), actions: this.actions,
      blocked_total: this.blockedTotal }, extra || {})
  }

  /** Élément visé par une action à référence, décrit avant l'action (la page peut changer ensuite). */
  async describeRef(req) {
    if (typeof req.ref !== 'string' || !/^e[0-9]{1,4}$/.test(req.ref)) return null
    const h = this.elements[Number(req.ref.slice(1))]
    if (!h) return null
    try {
      // Borné comme une action : une page qui boucle ne bloque pas la file des requêtes.
      let timer
      const d = await Promise.race([h.evaluate(describeElement),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), ACTION_TIMEOUT_MS) })])
        .finally(() => clearTimeout(timer))
      return refText(d)
    }
    catch {
      // Nœud détaché (nouveau rendu) : description relevée à la dernière lecture.
      const d = (this.descs || [])[Number(req.ref.slice(1))]
      return d ? refText(d) : null
    }
  }

  /** Détail d'une étape pour broker.log ; masqué, borné, sans contenu de page hors boîte de dialogue. */
  detail(req, action, el, res, err) {
    const d = {}
    const put = (k, v) => {
      const c = clip(typeof v === 'string' ? maskSecrets(this.redact(v.slice(0, MASK_INPUT_MAX))) : v, DETAIL_MAX[k])
      if (c) d[k] = c
    }
    if (KINDS.has(req.kind)) d.kind = req.kind
    put('note', req.note)
    if (el) put('target', el.text)
    put('value', sentValue(req, action, el))
    if (action === 'goto' || action === 'http') put('url', logUrl(req.url, this.target))
    if (action === 'http' && typeof req.method === 'string' && METHODS.has(req.method.toUpperCase())) {
      d.method = req.method.toUpperCase()
    }
    const status = resultStatus(res)
    if (status) d.status = status
    const dialog = res && Array.isArray(res.dialogs) && res.dialogs[0]
    if (dialog) put('dialog', `${dialog.type || 'dialog'}: ${dialog.message || ''}`)
    if (err) put('error', err)
    return d
  }

  element(req) {
    if (typeof req.ref !== 'string' || !/^e[0-9]{1,4}$/.test(req.ref)) throw new Refused('invalid element reference')
    const h = this.elements[Number(req.ref.slice(1))]
    if (!h) throw new Refused('unknown element reference: read the page again')
    return h
  }

  /** 1.2.7 : élément d'une action, encore dans le document, ou retrouvé après un nouveau rendu de la page
   * (application monopage qui remplace ses nœuds) : même balise, type, nom, id, libellé, texte d'aide, lien
   * et texte. Plusieurs candidats (lignes « Supprimer » d'une liste) : refusé, jamais deviné. Recherche bornée
   * par un seul délai d'action. */
  async live(req) {
    const h = this.element(req)
    let attached = false
    try { attached = await bounded(h.evaluate(e => e.isConnected)) }
    catch { attached = false }
    if (attached) return h
    const i = Number(req.ref.slice(1))
    const want = (this.descs || [])[i]
    if (!want) throw new Refused('element no longer on the page: read the page again')
    const same = d => d.tag === want.tag && d.type === want.type && d.name === want.name && d.id === want.id
      && d.label === want.label && d.placeholder === want.placeholder && d.href === want.href && d.text === want.text
    const found = await bounded((async () => {
      const out = []
      for (const c of (await this.page.$$(INTERACTIVE)).slice(0, ELEMENTS_MAX)) {
        let d
        try { d = await c.evaluate(describeElement) }
        catch { continue }
        if (d.visible && same(d)) out.push(c)
      }
      return out
    })()).catch(() => [])
    if (found.length > 1) throw new Refused('element ambiguous after the page changed: read the page again')
    if (found.length === 0) throw new Refused('element no longer on the page: read the page again')
    this.elements[i] = found[0]
    return found[0]
  }

  /** Action sur un élément ; nœud détaché entre la recherche et l'action : retrouvé une fois et rejoué. */
  async withElement(req, fn) {
    try { return await fn(await this.live(req)) }
    catch (e) {
      if (!/not attached|detached/i.test(String(e && e.message))) throw e
      return fn(await this.live(req))
    }
  }

  // L'instantané d'accessibilité rend la valeur des champs : celle d'un champ
  // mot de passe est masquée (valeur longue partout, valeur courte sur sa ligne).
  async hidePasswords(snapshot) {
    let values = []
    try { values = await this.page.$$eval('input[type=password]', els => els.map(e => String(e.value || ''))) }
    catch { values = [] }
    let out = snapshot
    for (const v of values.filter(Boolean).sort((a, b) => b.length - a.length)) {
      const esc = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      out = out.replace(new RegExp(`^(\\s*- textbox[^\\n]*?: )${esc}$`, 'gm'), '$1***')
      if (v.length >= 4) out = out.split(v).join('***')
    }
    return out
  }

  // Navigation refusée (requête abandonnée) : Chromium charge ensuite sa page
  // d'erreur, qui interromprait la navigation suivante. On l'attend ici ; une
  // navigation déjà interrompue par elle est refaite une fois.
  async navigate(fn) {
    for (let attempt = 0; ; attempt += 1) {
      try { return await fn() }
      catch (e) {
        const msg = String(e && e.message)
        if (attempt === 0 && msg.includes('interrupted by another navigation to "chrome-error:')) continue
        if (msg.includes('net::ERR_')) {
          await this.page.waitForURL(/^chrome-error:/, { timeout: 2000 }).catch(() => {})
        }
        throw e
      }
    }
  }

  async settle() {
    try { await this.page.waitForLoadState('domcontentloaded', { timeout: ACTION_TIMEOUT_MS }) }
    catch { /* page lente : l'état courant est rendu */ }
  }
}

function text(v, name, max) {
  if (typeof v !== 'string') throw new Refused(`${name} must be a string`)
  if (v.length > max) throw new Refused(`${name} is too long`)
  return v
}

// Valeur envoyée par une action, pour le journal. Une saisie n'est montrée que dans un champ connu qui
// n'est pas un mot de passe : élément non décrit (page occupée, élément détaché) = masquée.
function sentValue(req, action, el) {
  if (action === 'fill') return el && el.secret === false ? req.text : '***'
  if (action === 'select') return req.value
  if (action === 'press') return typeof req.key === 'string' ? req.key : undefined
  if (action === 'http' && typeof req.body === 'string') return maskBody(req.body.slice(0, MASK_INPUT_MAX))
  return undefined
}

/** Promesse bornée comme une action : une page qui boucle ne bloque pas la file des requêtes. */
function bounded(p) {
  let timer
  return Promise.race([p, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), ACTION_TIMEOUT_MS) })])
    .finally(() => clearTimeout(timer))
}

function refText(d) {
  const what = d.label || d.name || d.placeholder || d.text || d.id || ''
  return { text: `${d.tag}${d.type ? `[${d.type}]` : ''}${what ? ` « ${what} »` : ''}`, secret: d.type === 'password' }
}

function resultStatus(res) {
  const status = res && (res.http ? res.http.status : res.http_status)
  return Number.isInteger(status) && status >= 100 && status <= 599 ? status : null
}

// Lecture d'un élément interactif : fonction fixe du courtier, jamais fournie par l'agent.
function describeElement(el) {
  const attr = n => (el.getAttribute(n) || '').slice(0, 200)
  const tag = el.tagName.toLowerCase()
  const type = attr('type').toLowerCase()
  const label = (el.labels && el.labels[0] ? el.labels[0].innerText : '') || attr('aria-label') || attr('title')
  const r = el.getBoundingClientRect()
  return {
    tag, type, name: attr('name'), id: attr('id'), role: attr('role'),
    text: (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 120),
    label: String(label).replace(/\s+/g, ' ').trim().slice(0, 120),
    placeholder: attr('placeholder'), href: tag === 'a' ? attr('href') : '',
    action: tag === 'form' ? attr('action') : (el.form ? (el.form.getAttribute('action') || '') : '').slice(0, 200),
    method: el.form ? (el.form.getAttribute('method') || 'get').toLowerCase().slice(0, 10) : '',
    value: type === 'password' || type === 'hidden' ? '' : String(el.value === undefined ? '' : el.value).slice(0, 120),
    visible: r.width > 0 && r.height > 0,
  }
}

const ACTIONS = {
  /** 1.6.7 : état de la connexion du compte de test, revérifié quand c'est possible. */
  async session() {
    if (!this.session) return this.status({ session: null })
    if (this.session.state === 'verified') {
      const open = await this.sessionOpen().catch(() => null)
      if (open === false) Object.assign(this.session, { state: 'lost', reason: 'session-lost' })
    }
    const { state, reason, checks, probe } = this.session
    return this.status({ session: { state, reason, checks, during: Boolean(probe) } })
  },

  async status() {
    return this.status({ title: (await this.page.title()).slice(0, 200) })
  },

  async goto(req) {
    const url = text(req.url, 'url', 2000)
    let abs
    try { abs = new URL(url, this.target).href }
    catch { throw new Refused('invalid URL') }
    if (!this.inScope(abs)) throw new Refused('URL outside the target origin')
    const r = await this.navigate(() => this.page.goto(abs, { waitUntil: 'domcontentloaded' }))
    return this.status({ http_status: r ? r.status() : null })
  },

  async back() {
    const r = await this.navigate(() => this.page.goBack({ waitUntil: 'domcontentloaded' }))
    return this.status({ http_status: r ? r.status() : null })
  },

  async read() {
    let snapshot = ''
    try {
      const body = this.page.locator('body')
      snapshot = typeof body.ariaSnapshot === 'function' ? await body.ariaSnapshot({ timeout: ACTION_TIMEOUT_MS })
        : await body.innerText({ timeout: ACTION_TIMEOUT_MS })
    }
    catch { snapshot = '' }
    // Masquage avant la troncature : une valeur coupée en deux ne serait plus reconnue.
    snapshot = this.redact(await this.hidePasswords(snapshot))
    const handles = (await this.page.$$(INTERACTIVE)).slice(0, ELEMENTS_MAX)
    const elements = []
    this.elements = []
    this.descs = []
    for (const h of handles) {
      let d
      try { d = await h.evaluate(describeElement) }
      catch { continue }
      if (!d.visible && d.type !== 'hidden') continue
      this.elements.push(h)
      this.descs.push(d)
      delete d.visible
      elements.push(Object.assign({ ref: `e${this.elements.length - 1}` }, d))
    }
    const out = this.status({
      title: (await this.page.title()).slice(0, 200),
      snapshot: snapshot.slice(0, SNAPSHOT_MAX), truncated: snapshot.length > SNAPSHOT_MAX,
      elements, dialogs: this.dialogs.splice(0), blocked: this.blocked.splice(0),
    })
    return out
  },

  async click(req) {
    await this.withElement(req, h => h.click({ timeout: ACTION_TIMEOUT_MS }))
    await this.settle()
    return this.status({ dialogs: this.dialogs.splice(0) })
  },

  async fill(req) {
    const value = text(req.text, 'text', TEXT_MAX)
    await this.withElement(req, h => h.fill(value, { timeout: ACTION_TIMEOUT_MS }))
    return this.status()
  },

  async select(req) {
    const value = text(req.value, 'value', 500)
    await this.withElement(req, h => h.selectOption(value, { timeout: ACTION_TIMEOUT_MS }))
    await this.settle()
    return this.status()
  },

  async press(req) {
    if (!KEYS.has(req.key)) throw new Refused('key not allowed')
    await this.page.keyboard.press(req.key === 'Space' ? ' ' : req.key)
    await this.settle()
    return this.status({ dialogs: this.dialogs.splice(0) })
  },

  async requests() {
    return this.status({ requests: this.requests.slice(-50) })
  },

  async http(req) {
    const method = String(req.method || 'GET').toUpperCase()
    if (!METHODS.has(method)) throw new Refused('method not allowed')
    let abs
    try { abs = new URL(text(req.url, 'url', 2000), this.target).href }
    catch (e) { throw e instanceof Refused ? e : new Refused('invalid URL') }
    if (!this.inScope(abs)) throw new Refused('URL outside the target origin')
    if (this.session && isLogout(abs)) throw new Refused('sign-out links are not followed')
    const headers = {}
    const given = req.headers === undefined ? {} : req.headers
    if (!given || typeof given !== 'object' || Array.isArray(given) || Object.keys(given).length > 20) {
      throw new Refused('headers must be an object of at most 20 entries')
    }
    for (const [k, v] of Object.entries(given)) {
      const lk = k.toLowerCase()
      if (!HEADER_RE.test(k) || FORBIDDEN_HEADERS.has(lk) || (this.auth && lk === this.auth.name.toLowerCase())) {
        throw new Refused(`header not allowed: ${k.slice(0, 64)}`)
      }
      const value = text(v, 'header value', 2000)
      if (/[\r\n]/.test(value)) throw new Refused('header value must be a single line')
      headers[k] = value
    }
    const body = req.body === undefined ? undefined : text(req.body, 'body', HTTP_BODY_MAX)
    const r = await this.context.request.fetch(abs, { method, headers, data: body, maxRedirects: 0,
      timeout: ACTION_TIMEOUT_MS, failOnStatusCode: false, ignoreHTTPSErrors: true })
    // Corps lu en entier par Playwright : une réponse démesurée n'arrête que le
    // compagnon (limite mémoire du conteneur), et l'agent finit « skipped ».
    const raw = await r.body()
    const bodyText = this.redact(raw.subarray(0, HTTP_READ_MAX + 4096).toString('utf8'))
    const outHeaders = {}
    for (const { name, value } of r.headersArray()) {
      const ln = name.toLowerCase()
      // Cookies : noms seulement (la session de la cible reste dans le navigateur).
      const v = ln === 'set-cookie' ? `${value.split('=')[0].slice(0, 64)}=…` : this.redact(value).slice(0, 500)
      outHeaders[ln] = outHeaders[ln] ? `${outHeaders[ln]}, ${v}` : v
    }
    return this.status({ http: { status: r.status(), headers: outHeaders,
      body: bodyText.slice(0, HTTP_READ_MAX), truncated: raw.length > HTTP_READ_MAX } })
  },
}

// --------------------------------------------------------------------------
// Socket et journal
// --------------------------------------------------------------------------

function log(entry) {
  try { fs.appendFileSync(LOG, `${JSON.stringify(Object.assign({ t: new Date().toISOString() }, entry))}\n`, { mode: 0o600 }) }
  catch { /* journal facultatif */ }
}

function errorMessage(e) {
  if (e instanceof Refused) return e.message
  // Erreurs de Playwright : première ligne seulement, sans pile ni journal d'appel.
  return String(e && e.message ? e.message : e).split('\n')[0].slice(0, 300)
}

async function serve(broker) {
  let busy = false
  let queue = Promise.resolve()
  let pending = 0
  const server = net.createServer(conn => {
    if (busy) { conn.end(`${JSON.stringify({ ok: false, error: 'another client is connected' })}\n`); return }
    busy = true
    let buf = ''
    conn.setEncoding('utf8')
    // Réponses toujours dans l'ordre des requêtes (refus compris) ; une ligne trop
    // longue est ignorée jusqu'à son saut de ligne, puis refusée.
    let skipping = false
    const enqueue = fn => {
      pending += 1
      queue = queue.then(fn).then(res => {
        pending -= 1
        if (!conn.destroyed) conn.write(`${res}\n`)
      })
    }
    const refuse = error => () => JSON.stringify({ ok: false, error })
    conn.on('data', chunk => {
      buf += chunk
      for (;;) {
        const i = buf.indexOf('\n')
        if (i < 0) {
          if (buf.length > MAX_LINE) { skipping = true; buf = '' }
          return
        }
        const line = buf.slice(0, i)
        buf = buf.slice(i + 1)
        if (pending >= 4 * MAX_PENDING) { conn.destroy(); return }
        if (skipping || line.length > MAX_LINE) { skipping = false; enqueue(refuse('request too large')) }
        else if (pending >= MAX_PENDING) enqueue(refuse('too many pending requests'))
        else enqueue(() => answer(broker, line))
      }
    })
    conn.on('close', () => { busy = false })
    conn.on('error', () => { busy = false })
  })
  process.umask(0o077)
  try { fs.unlinkSync(SOCKET) }
  catch { /* absente */ }
  await new Promise((resolve, reject) => server.listen(SOCKET, resolve).on('error', reject))
  fs.chmodSync(SOCKET, 0o600)
  log({ event: 'ready' })
  return server
}

async function answer(broker, line) {
  let req
  try { req = JSON.parse(line) }
  catch { return JSON.stringify({ ok: false, error: 'invalid JSON' }) }
  const action = typeof req?.action === 'string' ? req.action.slice(0, 32) : '?'
  const origin = ORIGINS.has(req?.origin) ? req.origin : undefined
  const el = req && typeof req === 'object' ? await broker.describeRef(req) : null
  try {
    const res = await broker.handle(req)
    const shot = SHOT_ACTIONS.has(action) ? await broker.shot() : null
    // Vérification de la session : pas une étape de l'agent.
    if (action !== 'session') log(Object.assign({ action, ok: true, path: logPath(res.url) }, origin ? { origin } : {}, shot ? { shot } : {},
      broker.detail(req, action, el, res)))
    return broker.redact(JSON.stringify(Object.assign({ ok: true }, res)))
  }
  catch (e) {
    log(Object.assign({ action, ok: false }, origin ? { origin } : {},
      req && typeof req === 'object' ? broker.detail(req, action, el, null, errorMessage(e)) : {}))
    return broker.redact(JSON.stringify({ ok: false, error: errorMessage(e) }))
  }
}

async function main() {
  let broker
  try {
    broker = new Broker(process.env)
    await broker.start()
    const session = await broker.connect()
    if (session) log({ event: 'session', state: session.state, reason: session.reason })
    if (process.env.SCANORIA_BROWSER_LOGIN_ONLY === '1') {
      // Session remise au seul runner, par le répertoire du journal : aucun agent n'est là.
      const tmp = path.join(path.dirname(LOG), '.session.tmp')
      fs.writeFileSync(tmp, JSON.stringify(session || { state: 'failed', reason: 'page-error' }), { mode: 0o600, flag: 'wx' })
      fs.renameSync(tmp, path.join(path.dirname(LOG), 'session.json'))
      await broker.stop()
      process.exit(0)
    }
  }
  catch (e) {
    log({ event: 'failed', error: errorMessage(e) })
    process.stderr.write(`scanoria browser: ${errorMessage(e)}\n`)
    await broker?.stop()
    process.exit(3)
  }
  const server = await serve(broker)
  const shutdown = async () => {
    server.close()
    await broker.stop()
    try { fs.unlinkSync(SOCKET) }
    catch { /* déjà retirée */ }
    process.exit(0)
  }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

if (require.main === module) {
  main().catch(e => {
    process.stderr.write(`scanoria browser: ${errorMessage(e)}\n`)
    process.exit(3)
  })
}

module.exports = { parseTarget, makeScope, parseAuth, makeRedactor, Broker, ACTIONS, FORBIDDEN_HEADERS }
