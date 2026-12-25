// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Routes de l'application React et garde de navigation (équivalent de
// middleware/auth.global.ts) : connexion exigée, changement de mot de passe
// imposé, rôle minimal par page. Le serveur contrôle tout de nouveau : cette
// garde ne sert qu'à l'ergonomie. Chaque route figure aussi dans
// shared/ui-routes.ts, que le serveur lit pour servir cette application.

import { useEffect, type ComponentType } from 'react'
import { Route, Routes, useLocation, useNavigate } from 'react-router'
import { Center } from '@astryxdesign/core/Center'
import { Spinner } from '@astryxdesign/core/Spinner'
import type { Role } from '#shared/schemas'
import { useI18n } from './lib/i18n'
import { browser, goTo, registerNavigate } from './lib/link'
import { useSession } from './lib/session'
import { Shell } from './shell/Shell'
import DashboardPage from './pages/Dashboard'
import CodeCoveragePage from './pages/CodeCoverage'
import ProtectionsPage from './pages/Protections'
import ReliabilityPage from './pages/Reliability'
import AboutPage from './pages/About'
import GlossaryPage from './pages/Glossary'
import SystemPage from './pages/System'
import TlsPage from './pages/Tls'
import AuditPage from './pages/Audit'
import SeveritiesPage from './pages/Severities'
import UsersPage from './pages/Users'
import CounterReviewPage from './pages/CounterReview'
import VariantsPage from './pages/Variants'
import ProofsPage from './pages/Proofs'
import McpPage from './pages/Mcp'
import ApplicationsPage from './pages/Applications'
import ApplicationPage from './pages/Application'
import LoginPage from './pages/Login'
import OAuthConsentPage from './pages/OAuthConsent'

export interface PageDef {
  path: string
  Component: ComponentType
  public?: boolean
  /** Page plein écran, sans la coque (menu, barre de titre). */
  bare?: boolean
  role?: Role
}

export const PAGES: PageDef[] = [
  { path: '/', Component: DashboardPage },
  { path: '/login', Component: LoginPage, public: true, bare: true },
  { path: '/findings/reliability', Component: ReliabilityPage },
  { path: '/findings/protections', Component: ProtectionsPage },
  { path: '/findings/coverage', Component: CodeCoveragePage },
  { path: '/findings/variants', Component: VariantsPage },
  { path: '/findings/proofs', Component: ProofsPage },
  { path: '/findings/counter-review', Component: CounterReviewPage },
  { path: '/system/about', Component: AboutPage, public: true },
  { path: '/help/glossary', Component: GlossaryPage },
  { path: '/system', Component: SystemPage },
  { path: '/system/tls', Component: TlsPage },
  { path: '/system/audit', Component: AuditPage, role: 'operator' },
  { path: '/system/severities', Component: SeveritiesPage },
  { path: '/system/users', Component: UsersPage, role: 'admin' },
  { path: '/system/mcp', Component: McpPage },
  { path: '/applications', Component: ApplicationsPage },
  { path: '/applications/:id', Component: ApplicationPage },
  { path: '/oauth/consent', Component: OAuthConsentPage, bare: true },
]

/** Où envoyer l'utilisateur avant d'afficher la page ; null = la page s'affiche. */
export function guard(page: PageDef, session: ReturnType<typeof useSession>, fullPath: string): string | null {
  const user = session.state.user
  if (page.public) return null
  if (!user) return fullPath !== '/' ? `/login?next=${encodeURIComponent(fullPath)}` : '/login'
  if (user.must_change_password) return '/account'
  if (page.role && !session.can(page.role)) return '/'
  return null
}

function Guarded({ page }: { page: PageDef }) {
  const session = useSession()
  const { t } = useI18n()
  const { pathname, search, hash } = useLocation()
  const target = session.state.loaded ? guard(page, session, `${pathname}${search}${hash}`) : null
  useEffect(() => {
    if (target) goTo(target)
  }, [target])
  if (!session.state.loaded || target) {
    return <Center height="100dvh"><Spinner size="lg" label={t('app.loading')} /></Center>
  }
  if (page.bare) return <page.Component />
  return <Shell><page.Component /></Shell>
}

/** Adresse inconnue de l'application React : la page vient de la console Vue. */
function Elsewhere() {
  const { pathname, search, hash } = useLocation()
  useEffect(() => {
    browser.replace(`${pathname}${search}${hash}`)
  }, [pathname, search, hash])
  return null
}

export function App() {
  const navigate = useNavigate()
  useEffect(() => {
    registerNavigate(to => void navigate(to))
    return () => registerNavigate(null)
  }, [navigate])
  return (
    <Routes>
      {PAGES.map(p => <Route key={p.path} path={p.path} element={<Guarded page={p} />} />)}
      <Route path="*" element={<Elsewhere />} />
    </Routes>
  )
}
