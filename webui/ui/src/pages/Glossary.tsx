// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Glossaire intégré : chaque terme de la console expliqué en quelques lignes,
// filtrable ; le terme visé par l'ancre (#terme) est mis en évidence et montré.

import { useEffect, useMemo, useState } from 'react'
import { useLocation } from 'react-router'
import { Divider } from '@astryxdesign/core/Divider'
import { Heading } from '@astryxdesign/core/Heading'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { VStack } from '@astryxdesign/core/VStack'
import { GLOSSARY_TERMS } from '#shared/glossary'
import { Panel } from '../components/Panel'
import { useI18n } from '../lib/i18n'
import { PageFrame } from '../shell/PageFrame'

const norm = (s: string) => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase()

export default function GlossaryPage() {
  const { t, locale } = useI18n()
  const { hash } = useLocation()
  const current = hash.replace(/^#/, '')
  const [filter, setFilter] = useState('')

  const terms = useMemo(() => GLOSSARY_TERMS
    .map(id => ({ id, term: t(`glossary.terms.${id}.term`), short: t(`glossary.terms.${id}.short`), long: t(`glossary.terms.${id}.long`) }))
    .sort((a, b) => a.term.localeCompare(b.term, locale)), [t, locale])
  const shown = useMemo(() => {
    const q = norm(filter.trim())
    return q ? terms.filter(x => norm(`${x.term} ${x.short} ${x.long}`).includes(q)) : terms
  }, [terms, filter])

  useEffect(() => {
    if (current) document.getElementById(current)?.scrollIntoView({ block: 'center' })
  }, [current])

  return (
    <PageFrame title={t('glossary.title')}>
      <Text as="p" display="block" color="secondary">{t('glossary.help')}</Text>
      <TextInput label={t('glossary.filter')} isLabelHidden startIcon="search" placeholder={t('glossary.filter')} value={filter} onChange={setFilter} width={288} hasClear />
      {!shown.length && <Text as="p" display="block" color="secondary">{t('glossary.empty')}</Text>}
      {shown.length > 0 && (
        <Panel>
          {shown.map((x, i) => (
            <VStack key={x.id} id={x.id} gap={1} data-testid={`term-${x.id}`}>
              {i > 0 && <Divider />}
              <Heading level={2} color={current === x.id ? 'accent' : 'primary'}>{x.term}</Heading>
              <Text as="p" display="block">{x.short}</Text>
              <Text as="p" display="block" color="secondary">{x.long}</Text>
            </VStack>
          ))}
        </Panel>
      )}
    </PageFrame>
  )
}
