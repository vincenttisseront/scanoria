// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Connexion (publique, sans menu) : identifiant et mot de passe (comptes
// locaux ou annuaire LDAP), un bouton par fournisseur OIDC actif, retour du
// fournisseur (?sso=ok|denied|error). « next » n'accepte qu'un chemin interne.
// Sur un écran large, la carte montre à côté du formulaire ce que fait
// l'appliance ; sur un téléphone, le formulaire seul.

import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { useLocation } from 'react-router'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { Center } from '@astryxdesign/core/Center'
import { Divider } from '@astryxdesign/core/Divider'
import { Grid } from '@astryxdesign/core/Grid'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { Link } from '@astryxdesign/core/Link'
import { List, ListItem } from '@astryxdesign/core/List'
import { Section } from '@astryxdesign/core/Section'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { VStack } from '@astryxdesign/core/VStack'
import { useMediaQuery } from '@astryxdesign/core/hooks'
import { Boxes, KeyRound, ScanSearch, ShieldCheck, WifiOff } from 'lucide-react'
import { loginSchema } from '#shared/schemas'
import { apiFetch } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { browser, goTo } from '../lib/link'
import { useSession } from '../lib/session'
import { useQuery } from '../lib/useQuery'
import { DisplayPrefs, LocaleSwitch } from '../shell/PageFrame'

interface AboutLite { version: string, license: string, source_url: string | null }
interface Providers { ldap: boolean, oidc: { id: string, name: string, label: string }[] }

/**
 * Chemin interne seulement, même règle que le serveur (server/auth/pending.ts,
 * safeNext) : « //hôte », « /\\hôte » ou une tabulation (retirée par le
 * navigateur) mèneraient ailleurs, /api/ n'est pas une page. La connexion
 * elle-même renvoie vers « / ».
 */
const SAFE_NEXT = /^\/(?![/\\])[A-Za-z0-9/_.~%=&?-]{0,400}$/
export function nextPath(raw: string | null): string {
  if (!raw || !SAFE_NEXT.test(raw) || raw.startsWith('/api/')) return '/'
  return /^\/login(?:[/?]|$)/.test(raw) ? '/' : raw
}

function Pitch() {
  const { t } = useI18n()
  const points = [
    { icon: ShieldCheck, text: t('login.pointGate') },
    { icon: Boxes, text: t('login.pointIsolated') },
    { icon: WifiOff, text: t('login.pointOffline') },
  ]
  return (
    <Section variant="muted" padding={10} height="100%" dividers={['start']} data-testid="login-pitch">
      <VStack gap={6} height="100%" vAlign="center">
        <VStack gap={3}>
          <Heading level={2} type="display-3">{t('login.pitchTitle')}</Heading>
          <Text as="p" display="block" color="secondary">{t('login.pitchText')}</Text>
        </VStack>
        <List edge="flush">
          {points.map(p => (
            <ListItem
              key={p.text}
              align="first-line"
              startContent={<Icon icon={p.icon} color="accent" />}
              label={<Text>{p.text}</Text>}
            />
          ))}
        </List>
      </VStack>
    </Section>
  )
}

export default function LoginPage() {
  const { t } = useI18n()
  const session = useSession()
  const { search } = useLocation()
  const params = new URLSearchParams(search)
  const next = nextPath(params.get('next'))
  const sso = params.get('sso')
  const wide = useMediaQuery('(min-width: 768px)')

  const about = useQuery('login-about', signal => apiFetch<AboutLite>('/api/about', { signal }))
  const providers = useQuery('login-providers', signal => apiFetch<Providers>('/api/auth/providers', { signal }))
  const oidc = providers.data?.oidc ?? []

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [ssoLoading, setSsoLoading] = useState<string | null>(null)
  const [error, setErrorText] = useState(() => (sso === 'denied' ? t('login.ssoDenied') : sso === 'error' ? t('login.ssoError') : ''))
  // Chaque erreur, même identique à la précédente, reprend le focus et s'annonce.
  const [errorSeq, setErrorSeq] = useState(0)
  const setError = useCallback((text: string) => {
    setErrorText(text)
    if (text) setErrorSeq(n => n + 1)
  }, [])
  const errorRef = useRef<HTMLElement>(null)

  useEffect(() => {
    document.title = `${t('login.title')} · Scanoria`
  }, [t])

  // Connecté (déjà, après le formulaire ou au retour du fournisseur) : direction
  // « next », une seule fois.
  const { refresh } = session
  const signedIn = !!session.state.user
  const [ssoDone, setSsoDone] = useState(sso !== 'ok')
  const left = useRef(false)
  useEffect(() => {
    if (!signedIn || !ssoDone || left.current) return
    left.current = true
    goTo(next)
  }, [signedIn, ssoDone, next])

  // Retour du fournisseur OIDC : la session est relue ici (le cookie
  // SameSite=Strict n'accompagne pas une navigation venue d'un autre site).
  const ssoStarted = useRef(false)
  useEffect(() => {
    if (sso !== 'ok' || ssoStarted.current) return
    ssoStarted.current = true
    void refresh().then(() => setSsoDone(true))
  }, [sso, refresh])
  useEffect(() => {
    if (sso === 'ok' && ssoDone && !signedIn) setError(t('login.ssoError'))
  }, [sso, ssoDone, signedIn, t, setError])

  useEffect(() => {
    if (error) errorRef.current?.focus()
  }, [error, errorSeq])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (loading) return
    const body = { username: username.trim(), password }
    if (!loginSchema.safeParse(body).success) {
      setError(t('login.required'))
      return
    }
    setLoading(true)
    setError('')
    try {
      await apiFetch('/api/auth/login', { method: 'POST', body })
      await refresh()
    }
    catch (err) {
      setError(session.errorMessage(err))
      setPassword('')
    }
    finally {
      setLoading(false)
    }
  }

  function startSso(id: string) {
    setSsoLoading(id)
    browser.assign(`/api/auth/oidc/${encodeURIComponent(id)}/start?next=${encodeURIComponent(next)}`)
  }

  const a = about.data
  const form = (
    <VStack gap={wide ? 8 : 6} padding={wide ? 10 : 6} height="100%" vAlign="center">
      <HStack gap={2} vAlign="center">
        <Icon icon={ScanSearch} color="accent" size="lg" />
        <Text weight="semibold" size="lg">{t('app.name')}</Text>
      </HStack>
      <VStack gap={1}>
        <Heading level={1}>{t('login.title')}</Heading>
        <Text color="secondary">{t('login.subtitle')}</Text>
      </VStack>
      <VStack as="form" gap={4} onSubmit={onSubmit} aria-busy={loading} data-testid="login-form">
        <TextInput
          label={t('login.username')}
          value={username}
          onChange={setUsername}
          size="lg"
          htmlName="username"
          autoComplete="username"
          autoCapitalize="none"
          hasAutoCorrect={false}
          hasSpellCheck={false}
          enterKeyHint="next"
          hasAutoFocus
          isDisabled={loading}
        />
        <TextInput
          label={t('login.password')}
          type="password"
          value={password}
          onChange={setPassword}
          size="lg"
          htmlName="password"
          autoComplete="current-password"
          enterKeyHint="go"
          isDisabled={loading}
        />
        {error && (
          <VStack ref={errorRef} tabIndex={-1} role="alert" data-testid="login-error">
            <Banner status="error" title={error} collapsible={false} />
          </VStack>
        )}
        <Button type="submit" variant="primary" size="lg" width="100%" label={t('login.submit')} isLoading={loading} isDisabled={!!ssoLoading} />
        {providers.data?.ldap && (
          <Text as="p" display="block" type="supporting" color="secondary" data-testid="login-ldap-hint">{t('login.ldapHint')}</Text>
        )}
      </VStack>
      {oidc.length > 0 && (
        <VStack gap={3}>
          <Divider label={t('login.or')} />
          {oidc.map(p => (
            <Button
              key={p.id}
              size="lg"
              width="100%"
              icon={<Icon icon={KeyRound} />}
              label={t('login.ssoWith', { name: p.label })}
              isLoading={ssoLoading === p.id}
              isDisabled={!!ssoLoading || loading}
              onClick={() => startSso(p.id)}
              data-testid="login-sso"
            />
          ))}
        </VStack>
      )}
    </VStack>
  )

  return (
    <Section variant="muted" padding={0} minHeight="100dvh">
      <VStack minHeight="100dvh" vAlign="between" gap={4}>
        <HStack gap={1} vAlign="center" hAlign="end" padding={3}>
          <DisplayPrefs />
          <LocaleSwitch />
        </HStack>
        <Center axis="horizontal" paddingInline={wide ? 6 : 3}>
          <VStack as="main" width="100%" maxWidth={wide ? 1000 : 440}>
            <Card padding={0} width="100%" elevation="med">
              <Grid columns={wide ? 2 : 1} gap={0} align="stretch">
                {form}
                {wide && <Pitch />}
              </Grid>
            </Card>
          </VStack>
        </Center>
        <HStack gap={3} hAlign="center" vAlign="center" padding={4} data-testid="login-footer">
          {a && <Text type="supporting" color="secondary">{t('login.version', { version: a.version })}</Text>}
          {a && <Text type="supporting" color="secondary">{a.license}</Text>}
          {a?.source_url
            ? <Link href={a.source_url} isExternalLink type="supporting" color="secondary">{t('about.sourceTitle')}</Link>
            : <Link href="/system/about" type="supporting" color="secondary">{t('nav.about')}</Link>}
        </HStack>
      </VStack>
    </Section>
  )
}
