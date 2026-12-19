// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI de la page Veille (1.3.2, W12, W17, W20 ; 1.3.3, W16 ; 1.3.4, W6), repris par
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
}
