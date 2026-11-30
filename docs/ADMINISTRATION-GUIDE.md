<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Administration guide

*Version française : [GUIDE-ADMINISTRATION.md](GUIDE-ADMINISTRATION.md).*

This guide is for the person who installs and runs the Scanoria appliance.
People who scan their repositories and triage findings have their own guide:
[USER-GUIDE.md](USER-GUIDE.md). Technical details are in
[ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITE.md](SECURITE.md) (French).

In the examples, the appliance is named `analyse.exemple.test` and its
address is `192.0.2.20`.

## 1. Sizing

| Use | vCPU | RAM | Disk |
|---|---|---|---|
| Console only (minimum, installation refused below) | 2 | 4 GB | 40 GB |
| + recommended scanner selection | 4 | 8 GB | 80 GB |
| + SonarQube and Dependency-Track | 8 | 24 GB | 200 GB |
| + DefectDojo, DAST and CI runner | 8 to 12 | 32 GB | 300 GB |

Each module declares what it needs: the Catalog refuses, with a clear
message, to install a `service` module the machine cannot carry. The
**Health** page shows the real consumption of each module and flags those
that are no longer used.

## 2. Installation

### 2.1 Download and verify the ISO

The ISO is published in parts on each release of the repository, with a
signed `SHA256SUMS` file. Reassembly and verification are described in
[RELEASING.md](RELEASING.md#3-actifs-dune-release). Never install an ISO
whose signature you have not verified.

### 2.2 Install

1. Create a VM (or prepare a server) sized as in section 1, with a single
   disk. **Installation erases that disk.**
2. Boot from the ISO. Installation is fully automatic, then the machine
   restarts.

### 2.3 First-boot wizard

On first boot, a text-mode wizard opens on the machine console. It asks, in
order, for:

1. the language (French or English) and the keyboard;
2. the network: interface, DHCP or static address (gateway, DNS, search
   domain);
3. the appliance **fully qualified name**, for example
   `analyse.exemple.test`;
4. the time zone;
5. the password of the web console `admin` account (12 to 128 characters);
6. the password of the `sysadmin` system account (local console and SSH);
7. the **management networks**: the only networks allowed to reach the
   console and SSH (ports 22, 80 and 443), in CIDR notation, for example
   `192.0.2.0/24, 2001:db8::/48`.

A summary lets you correct anything before applying. The wizard then shows
the console address and the **fingerprint of the internal certificate
authority**: write it down, you will use it to check the certificate you
import on workstations.

At the end of first boot, the appliance runs its own smoke tests
(`scanoria-selftest`) and the hardening check
(`scanoria-selftest --hardening`).

### 2.4 DNS

Create two records in the company DNS:

```
analyse.exemple.test.     IN A  192.0.2.20
*.analyse.exemple.test.   IN A  192.0.2.20
```

The second one makes each application reachable by name
(`sonarqube.analyse.exemple.test`, `dtrack.analyse.exemple.test`…). The
console shows the expected records and checks that they resolve before it
enables a `service` module. These records are created by hand: signed
dynamic updates (RFC 2136, TSIG) are not available yet.

### 2.5 Certificates

At installation, the appliance creates its own certificate authority (CA)
and a certificate covering `analyse.exemple.test` and
`*.analyse.exemple.test`, renewed automatically.

- **System > TLS certificates > Download the CA certificate**: import it on
  workstations and browsers, after comparing its fingerprint with the one
  shown by the wizard. The CA can only sign the appliance name and its
  subdomains.
- **Import a certificate**: a certificate from the company CA can replace
  the internal one. It must cover the name and `*.name`; the console checks
  it. An imported certificate is not renewed automatically: the Health page
  warns before it expires.

### 2.6 First sign-in

Open `https://analyse.exemple.test` from a management network and sign in
with the `admin` account. The console immediately offers the Catalog with a
**recommended selection** of lightweight scanners (gitleaks, OSV-Scanner,
Trivy, Syft and Grype, ShellCheck, actionlint, Checkov). Nothing is
installed without your confirmation.

## 3. Day-to-day operation

### 3.1 Catalog and modules

The **Catalog** lists the available modules, with their license,
restrictions, resources and compatibility with the machine.

- **Install**: the appliance checks the catalog signature, the resources
  and, for a `service` module, DNS; it pulls the image (pinned by digest),
  runs the module test bench and only enables the module if it passes. On a
  failed health check: automatic rollback.
- **Update**: always on demand, preceded by a backup of the module. **Trial
  update**: the new version runs alongside the old one on the latest scans
  before you adopt it.
- **Disable** or **uninstall**: uninstalling asks whether to keep or delete
  the data (irreversible).
- A license that forbids use on private code or redistribution is flagged
  and blocks activation until you accept it explicitly.

**Packs** install the modules for a technology (Node, Python, Java, IaC,
containers) in one go.

### 3.2 Users and roles

**System > Users** manages local accounts. Three roles:

| Role | Can |
|---|---|
| `viewer` | view projects, scans and findings |
| `operator` | start scans, triage, request exceptions, manage DAST targets |
| `admin` | everything, including modules, users, exception approval, system settings |

The **Audit log** records every action; a row opens its details in a side
panel.

### 3.3 Forges and projects

Connect the company forge (Forgejo first, then GitHub and GitLab) from
**Projects**: the appliance creates its own application with minimal
permissions, enrolls the organisation's repositories and suggests a profile
for each one. Details are in [FORGES.md](FORGES.md) (French). Your
repositories' releases can go through the release gate:
[RELEASING.md](RELEASING.md#7-gate-de-release-scanoria-pour-vos-dépôts-08).

### 3.4 Firewall and management networks

Only management networks reach the console and SSH. Scanner containers have
no network at all; outbound access (AI connector, forges, backup
destinations, DAST targets) is opened per address and port, for the one
service that needs it.

### 3.5 Offline operation

An appliance without Internet receives **signed offline bundles** (module
images, vulnerability databases) produced by a connected appliance:
**System > Offline**. The console shows the age of each database and warns
past 7 days; beyond the freshness threshold, a verdict becomes inconclusive.

### 3.6 AI connector (optional)

**System > AI**: enter the address of a company Ollama server, check the
connection, then confirm activation in the dialog that shows what will be
sent. AI suggests and explains, it never decides; without the connector the
appliance works exactly the same.

## 4. Identity: LDAP/AD and OIDC

**System > Identity** (administrator) adds an identity provider:

- **LDAP / Active Directory**, LDAPS only (`ldaps://host[:port]`): bind
  account, user search base, user filter and login attribute (the defaults
  suit OpenLDAP and Active Directory), then the user's groups, through the
  `memberOf` attribute or a group search. A custom CA can be supplied; the
  server certificate is always verified.
- **OpenID Connect**: HTTPS issuer (configuration read from
  `/.well-known/openid-configuration`), client ID, optional client secret
  (without one: public client, PKCE only), scopes, groups claim and sign-in
  button label. The page shows the **redirect URI** to register with the
  provider, with a button to copy it.

Each provider maps **groups to roles** (full group DN for a directory, name
as sent by the provider for OIDC). A person whose groups match none is
refused. The role is read again at each sign-in. The optional **daily
synchronisation** disables accounts removed from the directory and updates
roles; without it, a removed account is refused at its next sign-in.

On the sign-in page, a directory login goes into the same form as local
accounts, and each active OIDC provider has its own button.

Fixed rules:

- a provider can only be enabled after a **successful test sign-in**;
  changing its address, settings or secret disables it until the next
  successful test;
- at least one **local administrator account** always stays active, as a
  fallback;
- an existing account is never linked to an external identity because the
  names look alike: an administrator **links it explicitly** ("Link an
  identity");
- secrets (bind password, client secret) are encrypted in the database,
  never shown again and never exported.

## 5. Single sign-on to modules

When an OIDC provider is active, the console itself offers **single
sign-on** on the page of each module that supports it, with a confirmation.
Console administrators become module administrators; other roles only get
read access.

| Module | Single sign-on |
|---|---|
| Dependency-Track | yes, as a public OIDC client (PKCE); the callback address to register with the provider is shown |
| SonarQube Community Build | no: this edition has no OIDC, local account only |
| DefectDojo | no: reserved for the Pro edition, local account only |

Each module's local administrator account remains valid as a fallback, and
**Reset the admin password** still works. If the OIDC provider is removed
or changed, the affected modules go back to local accounts and the console
says so. The technical reasons are in [MODULES.md](MODULES.md) (French).

## 6. Backups

**Backups** (administrator):

- **Destinations**: local disk, SMB or NFS share, S3-compatible storage over
  HTTPS. The local disk is enough to start; a share or S3 storage also
  protects against losing the machine. **Test the destination** checks
  access, and the firewall only opens towards that server and port.
- **Encryption key**: created with the first destination and shown **only
  once**. Store it off the appliance (password manager, vault), then confirm
  it by pasting it back: no backup runs before that confirmation. Without
  it, backups cannot be read, even by the appliance that made them after a
  reinstall. On a reinstalled appliance, **Take over an existing key** lets you
  read the old backups.
- **Content**: console database, module databases and volumes,
  configuration, internal CA and certificates, all encrypted before leaving
  the appliance.
- **Schedule**: daily without any setting, on demand (**Back up now**), and
  before each appliance update. Retention by count and by age, never
  deleting the last successful backup.
- **Verify** then **Restore**: the backup is verified first (decryption,
  checksums, database); the restore, confirmed in a dialog, sets the current
  state aside, replaces the console with the backup and checks its health
  before committing.
- A monthly **trial restore** into a throwaway database proves backups can be
  read. The page flags a failed backup, no success for more than 48 hours,
  or a trial restore that is too old.

## 7. Monitoring

**System > Monitoring** (administrator):

- **Prometheus**: `https://analyse.exemple.test/metrics` exposes the health of
  services and modules, the scan queue, database ages, verdicts, backups,
  sessions, AI tasks, DAST targets, certificates and disks, with no sensitive
  data. By default, collection without a token is allowed from management
  networks, and a **scrape token** (scope `metrics`, chosen validity) is
  required everywhere else; a button requires the token everywhere. The
  token value is only shown when it is created. The page gives a sample
  Prometheus configuration; a sample Grafana dashboard and alert rules are in
  `docs/exemples/supervision/`.
- **Syslog RFC 5424** (UDP, TCP or TLS) to a SIEM, with the audit log as an
  option, and **Mattermost, Microsoft Teams, Matrix**: these channels are set
  in **System > Notifications**, like e-mail and the signed webhook, with the
  same subscriptions and a test send.

## 8. Updates

**Updates** shows the available version and its release notes.

- Each update is **signed** and verified before installation.
- **Channel**: `stable` (default) or `prerelease` (validation instance).
- Installation **on demand**, or automatic within a **maintenance window**
  you define (days, start time, duration).
- Before installing: backup of the database and replaced files. After:
  health checks, and **automatic rollback** if the console does not come
  back.
- **Roll back to the previous version** in one click: version N-1 stays on
  the appliance.
- An appliance without Internet imports a signed archive on the same page.

System packages receive their security updates automatically. The catalog
index updates independently of the console.

## 9. Hardening

The appliance applies its own hardening at boot and after each update
(`scanoria-hardening apply`): SSH without `root` login, kernel settings,
bounded persistent journal, automatic security updates. It changes neither
the SSH port nor password authentication, and never cuts an open session.
Details and the findings table are in
[SECURITE.md](SECURITE.md#4-durcissement-de-lappliance-10) (French).

To check the state at any time, from the `sysadmin` account:

```
sudo scanoria-selftest --hardening
```

## 10. Troubleshooting

### 10.1 Smoke tests

```
sudo scanoria-selftest           # full check
sudo scanoria-selftest --quick   # quick check
sudo scanoria-selftest --json    # machine-readable report
```

Exit code 0: everything passes (or only warnings); 1: at least one check
fails, named in the output.

### 10.2 Logs

| Service | Log |
|---|---|
| Web console | `journalctl -u scanoria-console` |
| Scan queue | `journalctl -u scanoria-worker` |
| System service (modules, firewall, updates) | `journalctl -u scanoria-helper` |
| AI tasks | `journalctl -u scanoria-ai` |
| Hardening | `journalctl -u scanoria-hardening` |

Each scan keeps its full log, downloadable from the scan page.
**Scans > Health** shows failure rates and durations per tool.

### 10.3 Common cases

| Symptom | Likely cause | Action |
|---|---|---|
| A `service` module refuses to install | resources or DNS | compare the machine with section 1, check `*.name` (section 2.4) |
| The browser reports an unknown certificate | internal CA not imported | section 2.5 |
| "Inconclusive" verdict | a profile tool failed or a database is too old | scan page, then **System > Offline** or the Catalog |
| An update rolled back | health did not come back after installation | **Updates** shows the reason; `scanoria-helper` log |
| Console unreachable from a workstation | workstation outside management networks | add its network in **System** |

When the AI connector is active, the console also offers a plain-language
diagnosis of health alerts and installation failures.

## 11. License and source code

The appliance is licensed under AGPL-3.0-or-later. **System > About** shows
the license and the link to the source code of the installed version. Each
module keeps its own license, shown in the Catalog; third-party components
are listed in [OPEN-SOURCE.md](../OPEN-SOURCE.md).
