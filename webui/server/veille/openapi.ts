// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI de la page Veille (1.3.2, W12, W17, W20 ; 1.3.3, W16 ; 1.3.4, W6 ; 1.3.5, W10, W11), repris par
// server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const VEILLE_OPS: Record<string, Record<string, Op>> = {
  '/api/veille': {
    get: { summary: 'Vulnerability watch feed (1.3.2, W12), computed without AI from open dependency findings: one item per advisory, deduplicated by alias (CVE, GHSA, EUVD, OSV), with its identifiers, components and versions (fixed versions), projects, owners (CODEOWNERS), attack path (P2), high-risk reasons (W13: malicious, exploited, weaponized), KEV, exploit maturity, EPSS, threat index, withdrawn flag, CERT-FR references (1.3.3, display only), vendor CSAF advisories {publisher, id, url} and the number of findings whose package a vendor declares not affected (1.3.4, W6, display only) and alert date. Query days=7|30|90|365 (latest activity: finding first seen, OSV change, KEV entry, CERT-FR revision, vendor CSAF release), risk=all|high, mine=true (files owned by the caller or components they follow), project_id, q (identifier, CERT-FR reference, CSAF document or vendor, component or title), sort=recent|risk, limit ≤ 500; truncated when more than 5,000 open findings match', role: 'viewer' },
  },
  '/api/veille/coverage': {
    get: { summary: 'Vulnerability watch coverage (1.3.2, W20): per watch source (OSV, Trivy, Grype: scanner enabled and healthy, feed usable; 1.3.3: NVD by CPE for generic components with a CPE and a version, type generic-cpe, feed usable) the component types (purl) it covers; per component type of the latest SBOM of each project the covering sources; components no source covers (up to 200, never counted as safe); per project the component and uncovered counts', role: 'viewer' },
  },
  '/api/veille/sources': {
    get: { summary: 'Age of each watch database (1.3.6, W19): the watch feeds carried by an offline bundle with watch true (OSV, EPSS, KEV, end of life, CVE V5, EUVD, Exploit-DB, Metasploit, Nuclei CVEs, CERT-FR, NVD, CSAF) and the scanner databases read by the coverage (trivy-db, grype-db): installed, state, original date (kept by an offline import), age in days, threshold (max_age_days of the manifest, otherwise 7 days, as G16), fresh, origin (bundle or download), licence. stale lists the installed databases older than their threshold or without data; such a database covers nothing in /api/veille/coverage. Never part of the verdict', role: 'viewer' },
  },
  '/api/veille/digest': {
    get: { summary: 'Latest weekly vulnerability-watch summary (1.3.6, W18), built every Monday from 7 am for the previous 7 days WITHOUT AI: new advisories touching our projects (grouped by alias) and how many are high risk, projects touched, immediate alerts sent by reason, dependency findings fixed, open and high-risk open advisories, withdrawn advisories, watch databases too old, and the 10 riskiest advisories of the week (truncated true when more than 5000 open findings were read). summary is the AI summary in the caller\'s language (headline, week_summary, actions, model and digest; marked AI, null without connector or until ready, summary_pending while it runs); the AI only receives the projects not marked "no AI". { digest: null } before the first week. Never part of the verdict', role: 'viewer' },
  },
  '/api/veille/watches': {
    get: { summary: 'Components and vendors followed by the caller (1.3.2, W17)', role: 'viewer' },
    post: { summary: 'Follow a component {kind: component, ecosystem?, name} or a vendor {kind: vendor, ecosystem?, name: name prefix such as a Maven group or an npm scope} → 201; already followed: returned as is; at most 200 per account (409 E_TOO_MANY_WATCHES). Watch alerts touching it then reach the caller through a personal subscription with scope "mine"', role: 'viewer', status: 201 },
  },
  '/api/veille/watches/{id}': {
    delete: { summary: 'Stop following one of the caller\'s own components or vendors', role: 'viewer' },
  },
  '/api/veille/products': {
    get: { summary: 'Products used outside the SBOM (1.3.3, W16) of a project (?project_id=) or of the appliance (no project_id): CPE vendor, product, version, label; NVD CVEs whose vulnerable CPE criteria cover the declared version (null without a version; nvd_known counts all versions) CERT-FR publications of the last 12 months naming the product (name match, to check) and, 1.3.4 (W6), the 5 latest vendor CSAF advisories whose product tree cites the CPE vendor:product (exact match)', role: 'viewer' },
    post: { summary: 'Declare a product {project_id|null, vendor, product (CPE form, lowercase), version?, label, suggested_from?} → 201; already declared: version and label updated; at most 100 per scope (409 E_PRECONDITION, reason E_TOO_MANY_PRODUCTS). Minimum role operator; admin required for the appliance (project_id null); audited. Declared products of a project with a version are matched against the NVD at each scan of that project (findings of the tool scanoria-nvd, not counted by the gate until confirmed); products of the appliance belong to no scan and are only listed here with their NVD CVEs and CERT-FR publications', role: 'operator', status: 201 },
  },
  '/api/veille/products/suggestions': {
    get: { summary: 'Products suggested and not yet declared (1.3.3, W16): from the project detection (runtimes, CI, IaC) and agent inventory (K7), or for the appliance (PostgreSQL and Node.js with their version, nginx, Podman, Ollama when the AI connector is on)', role: 'viewer' },
  },
  '/api/veille/products/{id}': {
    delete: { summary: 'Remove a declared product; minimum role operator, admin required for a product of the appliance; audited', role: 'operator' },
  },
  '/api/veille/upstream': {
    get: { summary: 'Upstream release notes (1.3.5, W10): GitHub releases of the direct dependencies of the latest SBOMs (repository declared by the package registry) whose title or notes contain a security keyword (detected without AI), newest first: repository, tag, title, link, date, keywords, cited CVE/GHSA identifiers, text excerpt, AI subject (read the optional AI reading with /api/ai/output, kind upstream-release) and projects with the component versions used and whether a version published before the release is used (behind, null when unknown). Query days=30|90|365 (default 90), project_id, limit ≤ 200', role: 'viewer' },
  },
  '/api/projects/{id}/forge-alerts': {
    get: { summary: 'Forge security alerts of a project (1.3.5, W11), read-only every 6 hours: Dependabot alerts (GitHub) or dependency-scanning vulnerabilities (GitLab Ultimate); state of the last read (ok, permission-missing, unavailable, unsupported for Forgejo, error), forge kind, and per open alert its identifiers, package, manifest, severity, link and seen (a non-fixed Scanoria finding cites the same advisory). Never part of the verdict; scans of the default branch report forge-only alerts as a coverage gap', role: 'viewer' },
  },
}
