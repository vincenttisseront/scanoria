// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Parcours connecté vérifié (1.6.7, T3) : connexion d'un compte de test rejouée
// par le navigateur confiné, sans modèle ni script fourni.
//
// 1. Page de connexion ouverte sans session : le repère ne doit pas y être
//    visible, sinon il ne prouverait rien.
// 2. Identifiant et mot de passe saisis (formulaire en une ou deux étapes),
//    puis formulaire envoyé une seule fois : jamais d'essai répété, qui
//    verrouillerait le compte.
// 3. Repère cherché sur la page d'arrivée, puis sur la page d'accueil.
// 4. Session relevée : cookies de la cible, ou jeton « Authorization » que
//    l'application ajoute elle-même à ses requêtes.
// 5. Sonde de session : une requête GET simple dont la réponse prouve que la
//    session est encore ouverte, pour la garde des outils (guard.py).
//
// Un captcha, un second facteur ou une connexion chez un autre fournisseur ne
// sont jamais contournés : la connexion échoue, avec sa raison.
'use strict'

const STEP_MS = 10000
const MARKER_MS = 15000
const HEADER_MAX = 4000
const CANDIDATES = 12
const PATHS = 40
const PASSWORD = 'input[type=password]'
const USERNAME = ['input[autocomplete=username]', 'input[type=email]', 'input[name*="user" i]', 'input[name*="login" i]',
  'input[name*="mail" i]', 'input[id*="user" i]', 'input[id*="login" i]', 'input[type=text]', 'input[type=tel]', 'input:not([type])'].join(', ')
const CODE = 'input[autocomplete=one-time-code], input[name*="otp" i], input[name*="totp" i], input[name*="2fa" i], input[name*="mfa" i]'
const CAPTCHA = 'iframe[src*="captcha" i], iframe[title*="captcha" i], .g-recaptcha, .h-captcha, .cf-turnstile, [data-sitekey]'
// Liens de déconnexion : jamais suivis pendant un test connecté.
const LOGOUT_RE = /(?:^|[/._=-])(?:log-?_?out|sign-?_?out|logoff|d[eé]connexion|se-deconnecter|disconnect)(?:$|[/._?&=-])/i

class LoginFailed extends Error {}

function parseLogin(raw) {
  if (!raw) return null
  const v = JSON.parse(raw)
  for (const k of ['username', 'password', 'marker', 'path']) {
    if (typeof v[k] !== 'string' || !v[k]) throw new Error(`login: ${k} missing`)
  }
  return { username: v.username, password: v.password, marker: v.marker, path: v.path }
}

const isLogout = (url) => {
  try {
    const u = new URL(url)
    return LOGOUT_RE.test(decodeURIComponent(u.pathname) + u.search)
  }
  catch { return false }
}

async function firstVisible(page, selector) {
  for (const h of await page.$$(selector)) {
    if (await h.isVisible().catch(() => false) && await h.isEnabled().catch(() => false)) return h
  }
  return null
}

async function waitVisible(page, selector, ms) {
  const end = Date.now() + ms
  for (;;) {
    const h = await firstVisible(page, selector).catch(() => null)
    if (h || Date.now() >= end) return h
    await page.waitForTimeout(200)
  }
}

/** Repère visible à l'écran : texte rendu, espaces réduits, jamais un attribut ni un commentaire. */
async function markerVisible(page, marker, ms = 0) {
  const want = marker.replace(/\s+/g, ' ').trim().toLowerCase()
  const end = Date.now() + ms
  for (;;) {
    const text = await page.evaluate(() => document.body ? document.body.innerText : '').catch(() => '')
    if (text.replace(/\s+/g, ' ').toLowerCase().includes(want)) return true
    if (Date.now() >= end) return false
    await page.waitForTimeout(250)
  }
}

async function open(broker, url) {
  const r = await broker.navigate(() => broker.page.goto(url, { waitUntil: 'domcontentloaded' })).catch(() => null)
  if (!r) throw new LoginFailed(broker.blockedTotal ? 'other-origin' : 'page-error')
  if (r.status() >= 500 || r.status() === 404) throw new LoginFailed('page-error')
}

async function obstacle(page) {
  if (await firstVisible(page, CODE)) return 'second-factor'
  return await firstVisible(page, CAPTCHA) ? 'captcha' : null
}

async function signIn(broker, login) {
  const page = broker.page
  let field = await waitVisible(page, PASSWORD, 3000)
  const user = await firstVisible(page, USERNAME)
  if (!field && !user) throw new LoginFailed(await obstacle(page) || (broker.blockedTotal ? 'other-origin' : 'no-form'))
  if (user) await user.fill(login.username, { timeout: STEP_MS })
  if (!field) {
    // Connexion en deux étapes : l'identifiant d'abord.
    await user.press('Enter')
    field = await waitVisible(page, PASSWORD, STEP_MS)
    if (!field) throw new LoginFailed(await obstacle(page) || (broker.blockedTotal ? 'other-origin' : 'no-form'))
  }
  const seen = await obstacle(page)
  if (seen === 'captcha') throw new LoginFailed(seen)
  await field.fill(login.password, { timeout: STEP_MS })
  const from = page.url()
  let sent = false
  const onRequest = r => { if (r.method() !== 'GET' || r.isNavigationRequest()) sent = true }
  page.on('request', onRequest)
  await field.press('Enter')
  await page.waitForTimeout(1500)
  if (!sent && page.url() === from) {
    // Entrée sans effet, rien n'est encore parti : bouton du formulaire du mot de passe, ou à défaut de
    // formulaire le plus proche bouton du champ. Jamais un autre bouton de la page (cookies, inscription…).
    const button = await field.evaluateHandle((e) => {
      const seen = b => b.offsetParent !== null && !b.disabled
      const form = e.closest('form')
      for (let n = form || e.parentElement; n; n = form ? null : n.parentElement) {
        const all = [...n.querySelectorAll('button, input[type=submit]')].filter(seen)
        const b = all.find(x => x.type === 'submit') || all[0]
        if (b) return b
      }
      return null
    })
    await button.asElement()?.click({ timeout: STEP_MS }).catch(() => {})
  }
  page.off('request', onRequest)
}

/** Requête simple avec ou sans la session : statut et corps. */
async function fetchWith(context, url, headers) {
  try {
    const r = await context.request.fetch(url, { method: 'GET', headers, maxRedirects: 0, timeout: STEP_MS, failOnStatusCode: false, ignoreHTTPSErrors: true })
    return { status: r.status(), body: (await r.body()).subarray(0, 256 * 1024).toString('utf8') }
  }
  catch { return null }
}

/** Sonde qui distingue une session ouverte d'une session perdue, ou null si l'application n'en offre pas. */
async function findProbe(broker, login, session, seen) {
  const anonymous = await broker.browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: broker.auth ? { [broker.auth.name]: broker.auth.value } : {} })
  // Contexte neuf : la session n'y vient que de l'en-tête relevé, comme chez les outils.
  const open = async (url) => {
    const base = broker.auth ? { [broker.auth.name]: broker.auth.value } : {}
    const joined = broker.auth && broker.auth.name.toLowerCase() === session.name.toLowerCase() && session.name === 'Cookie'
      ? { Cookie: `${broker.auth.value}; ${session.value}` } : { ...base, [session.name]: session.value }
    return [await fetchWith(anonymous, url, joined), await fetchWith(anonymous, url, base)]
  }
  try {
    for (const url of [broker.page.url(), ...seen].filter(u => broker.inScope(u) && !isLogout(u)).slice(0, CANDIDATES)) {
      const [inside, outside] = await open(url)
      if (!inside || !outside || inside.status !== 200) continue
      const u = new URL(url)
      const path = u.pathname + u.search
      if (path.length > 500 || path.startsWith('//')) continue
      if (inside.body.includes(login.marker) && !outside.body.includes(login.marker)) return { path, kind: 'marker' }
      if (outside.status !== 200 && outside.status < 500 && outside.status !== 429) return { path, kind: 'status' }
    }
    return null
  }
  finally {
    await anonymous.close().catch(() => {})
  }
}

/** Connexion complète ; rend { state: 'verified', header, probe } ou { state: 'failed', reason }. */
async function login(broker, creds) {
  const page = broker.page
  const loginUrl = new URL(creds.path, broker.target).href
  if (!broker.inScope(loginUrl)) return { state: 'failed', reason: 'other-origin' }
  const seen = []
  let bearer = null
  const onRequest = (r) => {
    if (!broker.inScope(r.url())) return
    const value = r.headers().authorization
    if (value && !(broker.auth && broker.auth.name.toLowerCase() === 'authorization')) bearer = value
    if (r.method() === 'GET' && ['xhr', 'fetch'].includes(r.resourceType()) && !seen.includes(r.url())) seen.push(r.url())
  }
  try {
    await open(broker, loginUrl)
    if (await markerVisible(page, creds.marker, 1000)) throw new LoginFailed('marker-public')
    page.on('request', onRequest)
    await signIn(broker, creds)
    if (!await markerVisible(page, creds.marker, MARKER_MS)) {
      const seenNow = await obstacle(page)
      if (seenNow) throw new LoginFailed(seenNow)
      if (await firstVisible(page, PASSWORD)) throw new LoginFailed('login-refused')
      await open(broker, broker.target.href)
      if (!await markerVisible(page, creds.marker, STEP_MS)) throw new LoginFailed('marker-missing')
    }
    const cookies = await broker.context.cookies(broker.target.href)
    let header = null
    if (bearer) header = { name: 'Authorization', value: bearer }
    else if (cookies.length) header = { name: 'Cookie', value: cookies.map(c => `${c.name}=${c.value}`).join('; ') }
    if (!header) throw new LoginFailed('no-session')
    if (header.value.length > HEADER_MAX || !/^[\x20-\x7e]+$/.test(header.value)) throw new LoginFailed('session-unusable')
    // 1.6.15 (T6) : attributs des cookies (jamais leur valeur) et chemins que l'application a elle-même
    // demandés, sans leur requête, qui peut porter un code à usage unique.
    const now = Date.now() / 1000
    const attributes = cookies.slice(0, 40).map(c => ({ name: c.name, secure: c.secure, http_only: c.httpOnly, same_site: c.sameSite || null,
      days: c.expires > 0 ? Math.round((c.expires - now) / 8640) / 10 : null }))
    const paths = [page.url(), ...seen].filter(u => broker.inScope(u) && !isLogout(u)).slice(0, PATHS).map((u) => { return new URL(u).pathname })
    return { state: 'verified', header, probe: await findProbe(broker, creds, header, seen), marker: creds.marker, cookies: attributes, paths }
  }
  catch (e) {
    // Classe et première ligne de Playwright seulement, masquées : utiles au diagnostic de l'appliance.
    if (!(e instanceof LoginFailed)) process.stderr.write(`scanoria login: ${broker.redact(String(e && e.message).split('\n')[0]).slice(0, 200)}\n`)
    return { state: 'failed', reason: e instanceof LoginFailed ? e.message : 'page-error' }
  }
  finally {
    page.off('request', onRequest)
  }
}

module.exports = { parseLogin, login, isLogout, LOGOUT_RE }
