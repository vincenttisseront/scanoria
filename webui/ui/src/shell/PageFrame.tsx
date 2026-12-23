// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Cadre commun d'une page (équivalent de PageShell.vue) : barre de titre avec
// les actions de la page, l'affichage et la langue, puis le corps défilant.
// Le titre de l'onglet suit le titre de la page.

import { useEffect, type ReactNode } from 'react'
import { DropdownMenu, DropdownMenuDivider, DropdownMenuGroup, DropdownMenuRadioGroup, DropdownMenuRadioItem } from '@astryxdesign/core/DropdownMenu'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Layout, LayoutContent, LayoutHeader } from '@astryxdesign/core/Layout'
import { Selector } from '@astryxdesign/core/Selector'
import { SideNavCollapseButton } from '@astryxdesign/core/SideNav'
import { VStack } from '@astryxdesign/core/VStack'
import { Languages, PanelLeftClose, PanelLeftOpen, SunMoon } from 'lucide-react'
import { LOCALES, useI18n, type Locale } from '../lib/i18n'
import { useDisplay } from './display'
import { useMenuCollapse } from './Shell'

export function DisplayPrefs() {
  const { t } = useI18n()
  const { theme, setTheme, density, setDensity } = useDisplay()
  return (
    <DropdownMenu
      alignment="end"
      renderTrigger={props => (
        <IconButton {...props} label={t('display.title')} variant="ghost" icon={<Icon icon={SunMoon} />} data-testid="display-prefs" />
      )}
    >
      <DropdownMenuGroup title={t('display.theme')}>
        <DropdownMenuRadioGroup label={t('display.theme')} value={theme} onChange={v => setTheme(v as typeof theme)}>
          {(['system', 'light', 'dark'] as const).map(v => <DropdownMenuRadioItem key={v} value={v} label={t(`display.${v}`)} />)}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
      <DropdownMenuDivider />
      <DropdownMenuGroup title={t('display.density')}>
        <DropdownMenuRadioGroup label={t('display.density')} value={density} onChange={v => setDensity(v as typeof density)}>
          {(['comfortable', 'compact'] as const).map(v => <DropdownMenuRadioItem key={v} value={v} label={t(`display.${v}`)} />)}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
    </DropdownMenu>
  )
}

export function LocaleSwitch() {
  const { t, locale, setLocale } = useI18n()
  return (
    <Selector
      label={t('app.language')}
      isLabelHidden
      size="sm"
      startIcon={Languages}
      value={locale}
      options={LOCALES.map(l => ({ value: l.code, label: l.name }))}
      onChange={v => v && setLocale(v as Locale)}
    />
  )
}

export function PageFrame({ title, actions, children }: { title: string, actions?: ReactNode, children: ReactNode }) {
  useEffect(() => {
    document.title = title ? `${title} · Scanoria` : 'Scanoria'
  }, [title])
  const collapse = useMenuCollapse()
  return (
    <Layout
      header={(
        <LayoutHeader hasDivider padding={4}>
          <HStack gap={2} paddingInline={2} vAlign="center" hAlign="between" wrap="wrap">
            <HStack gap={2} vAlign="center">
              {collapse && (
                <SideNavCollapseButton collapsible={collapse}>
                  <Icon icon={collapse.isCollapsed ? PanelLeftOpen : PanelLeftClose} />
                </SideNavCollapseButton>
              )}
              <Heading level={1} maxLines={1}>{title}</Heading>
            </HStack>
            <HStack gap={1} vAlign="center" wrap="wrap">
              {actions}
              <DisplayPrefs />
              <LocaleSwitch />
            </HStack>
          </HStack>
        </LayoutHeader>
      )}
      content={(
        <LayoutContent padding={6}>
          <VStack hAlign="center">
            <VStack gap={6} width="100%" maxWidth={1152}>{children}</VStack>
          </VStack>
        </LayoutContent>
      )}
    />
  )
}
