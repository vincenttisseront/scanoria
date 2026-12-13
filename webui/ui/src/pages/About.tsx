// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// À propos et licence : AGPL-3.0-or-later, lien vers le code source de la
// version installée (article 13). Page publique.

import { Banner } from '@astryxdesign/core/Banner'
import { Heading } from '@astryxdesign/core/Heading'
import { Link } from '@astryxdesign/core/Link'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Divider } from '@astryxdesign/core/Divider'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { apiFetch } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useQuery } from '../lib/useQuery'
import { PageFrame } from '../shell/PageFrame'

export interface About {
  product: string
  version: string
  license: string
  copyright: string
  license_url: string
  source_url: string | null
  repository_url: string | null
}

export default function AboutPage() {
  const { t } = useI18n()
  const about = useQuery('about', signal => apiFetch<About>('/api/about', { signal }))
  const a = about.data

  return (
    <PageFrame title={t('about.title')}>
      {about.status === 'pending' && !a && <Spinner label={t('app.loading')} />}
      {about.status === 'error' && <Banner status="error" title={t('errors.generic')} />}
      {a && (
        <VStack gap={4}>
          <MetadataList>
            <MetadataListItem label={t('about.product')}><Text>{a.product}</Text></MetadataListItem>
            <MetadataListItem label={t('about.version')}><Text>{a.version}</Text></MetadataListItem>
            <MetadataListItem label={t('about.license')}>
              <Text>
                {a.license}
                {' · '}
                <Link href={a.license_url} isExternalLink>{t('about.licenseLink')}</Link>
              </Text>
            </MetadataListItem>
          </MetadataList>
          <Text as="p" display="block">{a.copyright}</Text>
          <Text as="p" display="block" color="secondary">{t('about.licenseText')}</Text>
        </VStack>
      )}
      {a && <Divider />}
      {a && (
        <VStack gap={3}>
          <Heading level={2}>{t('about.sourceTitle')}</Heading>
          <Text as="p" display="block">{t('about.sourceText')}</Text>
          {a.source_url
            ? <Link href={a.source_url} isExternalLink isStandalone>{t('about.sourceLink', { version: a.version })}</Link>
            : <Banner status="warning" title={t('about.sourceUnavailable')} />}
          <Text as="p" display="block" type="supporting" color="secondary">{t('about.modulesNote')}</Text>
          <Text as="p" display="block" type="supporting" color="secondary" data-testid="about-data-notices">{t('about.dataNotices')}</Text>
        </VStack>
      )}
    </PageFrame>
  )
}
