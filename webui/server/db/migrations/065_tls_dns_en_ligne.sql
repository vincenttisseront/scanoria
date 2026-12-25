-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.6.11 (T8) : demande check-dast-dns du helper, lecture des enregistrements DNS
-- d'une application en ligne. Le relevé TLS va dans dast_facts (kind « tls »),
-- la réponse DNS reste dans helper_requests.output.
ALTER TABLE helper_requests DROP CONSTRAINT helper_requests_type_check;
ALTER TABLE helper_requests ADD CONSTRAINT helper_requests_type_check CHECK (type IN (
    'set-hostname', 'set-admin-networks', 'issue-certificate',
    'import-certificate', 'check-update', 'apply-update',
    'rollback-update', 'set-update-policy', 'run-selftest',
    'refresh-catalog', 'install-modules', 'uninstall-module',
    'set-module-state', 'update-module', 'check-dns',
    'set-ai-endpoint', 'backup-module', 'restore-module',
    'reset-service-admin', 'refresh-feeds', 'package-dates',
    'export-bundle', 'import-bundle', 'set-mirror', 'trust-key',
    'self-sbom', 'run-canaries', 'start-trial', 'prefetch-images',
    'validate-ruleset', 'sign-release-report', 'sign-attestation',
    'register-runner', 'unregister-runner',
    'resolve-dast-target', 'set-private-catalog',
    'run-backup', 'restore-backup', 'test-backup-destination', 'configure-service-sso',
    'set-module-update-policy', 'manage-dtrack', 'upstream-releases',
    'check-dast-dns'));

-- Dernière réponse DNS d'une application.
CREATE INDEX helper_requests_dast_dns ON helper_requests ((params->>'target_id'), created_at DESC) WHERE type = 'check-dast-dns';
