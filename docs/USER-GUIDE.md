<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# User guide

*Version française : [GUIDE-UTILISATEUR.md](GUIDE-UTILISATEUR.md).*

This guide is for teams who have their repositories scanned by Scanoria and
who triage the findings. Installing and running the appliance is covered in
[ADMINISTRATION-GUIDE.md](ADMINISTRATION-GUIDE.md).

In the examples, the console answers on `https://analyse.exemple.test`.

## 1. Signing in

Open the console in a browser. Depending on the configuration, sign in with
a local account, with your directory login (same form) or with the button
of the company identity provider. The language (French or English) is set
in **My account**.

Your role decides what you can do:

- `viewer`: view;
- `operator`: start scans, triage, request exceptions;
- `admin`: in addition, approve exceptions and administer the appliance.

The side menu has three categories: **Analysis** (projects, scans, findings,
then the *Follow-up* and *Policies* groups), **Modules** (catalog and the
applications of installed modules) and **Administration** (*Integrations*,
*Platform*, *Access* and *Operations* groups). A group opens with a click or
from the keyboard (Enter, Space, arrows); the browser remembers open groups,
and the group of the current page opens by itself. You only see the entries
your role allows. With the menu collapsed (icons only), clicking a group (or
pressing Enter) shows its entries.

## 2. Adding a project

**Projects > Add a project**: enter the Git repository address (HTTPS with
a token, or SSH with a deploy key), or upload an archive. The wizard detects
languages, package managers, Dockerfiles, IaC and CI workflows, then
suggests a **profile** and the useful modules. Nothing is installed without
an administrator's confirmation.

When the forge is connected, the organisation's repositories are added
automatically: you often have nothing to do.

A repository can carry its configuration in an optional `.scanoria.yml`
file, for example:

```yaml
version: 1
profiles:
  pr: rapide
  release: release
```

The full format and its limits are in [CONFIGURATION.md](CONFIGURATION.md)
(French).

## 3. Starting a scan

A scan starts:

- by hand, from the project page;
- on a schedule (nightly, or on each new commit);
- on each push or PR, through the forge webhook;
- from your CI, with the `scanoria-scan` client.

Common profiles:

| Profile | Content |
|---|---|
| `rapide` | secrets, dependencies, shell scripts, workflows |
| `complet` | all installed and active modules |
| `conteneur` | scan of an image |
| `dast` | test of a running application, on an authorised target |
| `release` | all applicable modules, to decide on publication |

**Scans** shows the queue, the history and the log of each scan.

**Online applications** shows, for each declared target, what the last test
really reached: *reached*, *partly filtered*, *login required*, *test blocked*
by a protection, *test stopped* so as not to disturb the application, or
*unreachable*. A blocked or stopped test never counts as good: the page says
why, and how to let the appliance through your firewall. The findings shown come
from the last test that reached the application.

A permanent application is tested again **every week**, read-only, at night,
even when the code has not changed. Its page shows the **changes since the
previous test**, and an operator can set the start window there or turn
monitoring off. You are only told when there is something new (notification
"Change on an online application").

To test what lies behind a **login** too, an administrator adds a test account
on the application page: user name, password, login page and marker, a text
visible only once logged in. Use an account reserved for tests, with limited
rights, without second factor or captcha. If the login fails, the application
is not reported as tested, and the page says why.

With the module "Checks of an online application", the page also compares the
**routes of the code** with what the application exposes: a route protected in
the code but open online, a reserved address anyone can see, a route that is not
found. Nothing is changed: routes that could change data are listed as "not
requested".

With the module "SSLyze", the **Checks** tab shows in how many days the
certificate expires, the accepted TLS versions and the known flaws. You are told
30 days, then 7 days before the expiry. The "Domain name" part reports an
address that changed or an abandoned alias.

With the module "Scripts served by an application", the same tab lists the
JavaScript libraries your users really receive, their flaws and the version that
fixes them, and the scripts loaded from another site.

With a second test account ("Settings" tab) and the module
"Sessions and rights by role", the page also tells whether one account can read
the pages reserved for the other, and whether the session is well protected.

With the "Schemathesis" module, the "Checks" tab also shows which operations of
the API were tested, their defects, and those that were not, with the reason.

When the watch reports an **exploited vulnerability** in a component of the
project, the Nuclei module immediately looks for it on the online application,
read-only. If it is visible there, the page shows it at the top and you are told.
"Nothing seen" does not mean "fixed": only updating the component does.

The **"Online version and approved version"** panel says whether the running
application is the latest release accepted by the quality gate, an older one, a
refused release or a version modified on the server. If the application does not
announce its version, declare the address where to read it in the "Settings" tab.
"Unknown version" does not mean "compliant".

## 4. Reading findings

**Findings** gathers what all tools found, in a common format: tool, rule,
severity (`critical`, `high`, `medium`, `low`, `info`), file and line. The
same problem found by several tools appears once, with a confidence score.
A finding that moves in the code is not counted as new.

The list and the exports open on **To fix**: only what needs action. The
"N hidden" counter tells what is left out, and each reason opens in one click:

- **Handled**: false positives, accepted risks, fixed findings;
- **Annotated in the code**: the default branch suppresses the finding
  (`nosemgrep`, `checkov:skip`, `NOSONAR`…);
- **Not applicable here**: the tool's rule does not apply to this line, judging by
  the code around it (local address, reduced capabilities…); the details say why;
- **Removed secrets, to revoke**: the secret is no longer in the code; if it was
  real, it still has to be revoked;
- **Waiting for a fix**: no fixed version is known; the finding comes back by
  itself as soon as there is one;
- **Already fixed**: the installed version contains the fix, the OSV advisory
  range is wrong and no other tool reports the vulnerability;
- **Quality and good practices**: code quality, unpinned package versions,
  missing HEALTHCHECK…; the "quality" filter shows quality findings too;
- **Rule set aside**: a person set this rule aside until a given date because it
  is unreliable here (section 5);
- **Low and informational**: filtering on these severities shows them too.

All vulnerabilities of one version of a component take **one row**, with the
version that fixes them all; one click shows them one by one.

While open, a critical finding, an exploited vulnerability, a secret, a
malicious package and whatever blocks the last verdict are always shown. Hiding
never changes the verdict: an annotation in the code is not an approved
exception.

The value of a detected secret is **never** stored: only its location and
type. A secret stays "to revoke" until someone marks it revoked.

Clicking a finding opens its **sheet** in a side panel, without leaving the
list. At the top, three key facts: the **suggested fix** (fixed version of a
dependency, secret revocation or verified fix), the **reachability** of a
dependency vulnerability (AI opinion, no effect on the verdict) and
**exploitation** (KEV, EPSS). Clicking a fact scrolls to its section. The
arrows in the header, or the `J` and `K` keys, move to the next or previous
finding; the link button copies the sheet's address, which can be shared.

For a vulnerable dependency, the sheet also shows **how it got in**: a
graph from the application at the top down to the vulnerable component at
the bottom, showing which direct dependencies bring it in. The shortest path
is highlighted; hovering a component, or picking a path in the list below,
lights up the paths that go through it. The graph comes from the SBOM of the
latest scan; an SBOM recorded before 1.1.10 has none, and the sheet only says
whether the dependency is direct until the next scan.

![How a vulnerable dependency got in](captures/graphe-dependances/apres.webp)

When AI is enabled, a finding may carry an explanation, a triage suggestion
or a verified fix, always marked "suggested by AI". They are only
suggestions: the status only changes when you click.

To fix with your own coding agent (Claude Code, Cursor…), the **Fix prompt**
button of the sheet prepares a text to paste into the agent, opened on the
repository; the one on a scan page covers the 40 highest-priority problems "To
fix". The whole text is shown before you copy it: the appliance sends nothing,
but what you paste reaches your agent's AI. Secrets are masked in it. A project
marked "no data sent to AI" has no prompt. Run a new scan after the fix to
confirm it.

## 5. Triage

Each finding has a status: `new`, `confirmed`, `false positive`, `accepted
until …` or `fixed`.

- **Bulk triage**: a rule (path, tool, rule, severity) applies a status to
  several findings, with a justification and an end date. Its effect is
  shown before it is applied.
- **Exception**: to accept a risk, request an exception with a reason and an
  end date. An administrator approves or refuses it; it becomes blocking
  again when it expires. You cannot approve your own request, nor an
  exception about your own commit.
- **Vulnerable function** (sheet, filter, "function called" badge): for a
  dependency CVE, tells whether your code calls the function targeted by the
  advisory, with the locations. "Deduced from the advisory text" means less
  reliable. "Not called directly" never means "no risk": another dependency may
  call it. Severity and verdict do not change.
- **Scope** (sheet, *Scope* filter, SBOM): a dependency used only for
  development, according to the lock files and images of the repository, leaves
  the *To fix* view (*Development dependencies* view) and ranks after what is
  shipped. A code file no image copies also ranks after, without being hidden.
  Always shown: malicious package, critical or exploited flaw, finding that
  blocks the verdict. "Undetermined" means treated as shipped.
- **Secret validity** (sheet and *Secret validity* filter): what its shape tells
  without asking the provider, with the *Secret validity* module: expired, still
  valid, encrypted, known example, test key or impossible token. "Unknown" means
  treat it as valid. Severity and verdict do not change: marking the secret
  revoked or "not a secret" is up to you.
- **Data path** (sheet of a code analysis finding): how a received value reaches
  the dangerous call, step by step, across functions and files. A step that
  already validates or cleans the value is a good reason for a false positive.
- **Rule reliability** (*Follow-up* menu): what tools and their rules are worth,
  judging by your triage. A confirmed finding, an accepted risk or a revoked
  secret counts for the rule, a false positive counts against it. Nothing is
  concluded below 5 judgements, and neither triage rules nor "agent" or "bot"
  accounts count. For a *noisy* rule (at least 80% false positives), the page
  suggests a triage rule limited to the folder of its false positives, or
  **setting it aside** with a reason and an end date: its findings leave "To
  fix", except those that are critical, exploited, secrets or blocking. **The
  verdict does not change.** Only an administrator can do it for the whole
  appliance.
- **Code coverage** (*Follow-up* menu): what your tools can really look for, from the
  latest scan of the default branch. A language is covered only if a tool has rules
  for it; the page gives their number per flaw type and suggests the modules that
  would fill a gap. On every scan, Opengrep must also find **planted flaws**, known
  flaws placed in a temporary copy of the project and never executed. If some are
  missed, check the `.semgrepignore` file of the repository first. None of this
  blocks the verdict.
- **Protection functions** (*Follow-up → Protections* menu): the functions of your code that
  make a value safe, per language and flaw type. Choose a project: the page
  suggests those that at least two false positives and no real flaw go through.
  Before declaring a function, look at the findings that go through it. An
  administrator approves it with a reason and an end date; an operator requests
  it. From the next scan, its findings leave “To fix”, unless they are critical,
  exploited or blocking; after the end date they return with the following scan.
  **The verdict does not change.** Approve a function only
  after reading it: the appliance does not check what it does.
- **My findings**: findings assigned to you by the repository's
  `CODEOWNERS` file.

## 6. Quality gate and verdict

The project **quality gate** gives a verdict for each scan:

- **passed**: no threshold crossed;
- **failed**: a threshold is crossed (secret, vulnerability above the
  threshold, `high` SAST finding…);
- **inconclusive**: a profile tool failed, or a vulnerability database is
  too old. This verdict blocks too.

The scan page explains the verdict and lists the actions that would unblock
it. The verdict is also published as a commit status in the forge and as a
badge.

## 7. In CI

Download the client from the console, then call it in your CI:

```
curl -fsSo scanoria-scan https://analyse.exemple.test/api/gates/client
SCANORIA_TOKEN=… scanoria-scan --url https://analyse.exemple.test \
    --project 12 --ref main --wait
```

The token is read from `SCANORIA_TOKEN`, never from an argument. On Forgejo,
GitHub or GitLab, `--oidc` replaces the token with the CI identity.

| Exit code | Meaning |
|---|---|
| 0 | passed |
| 1 | failed |
| 2 | inconclusive, scan error or timeout |
| 3 | usage, access or network error |

Ready-made templates (Forgejo and GitHub actions, GitLab CI, Jenkins,
Tekton) and the release gate are described in
[RELEASING.md](RELEASING.md#7-gate-de-release-scanoria-pour-vos-dépôts-08)
(French).

In a PR, new findings are posted as a comment and on the diff lines. When
the gate blocks, a "request an exception" link or the `/scanoria accept`
comment command opens a request
([FORGES.md](FORGES.md#5-scanoria-accept-j15), French).

## 8. Releases

If your repository sends its releases through the appliance, each candidate
tag is scanned with the `release` profile. The release is only published
with a passed verdict. The release report, signed by the appliance, is
checked with `scanoria-verify`:

```
curl -fsSo scanoria-verify https://analyse.exemple.test/api/releases/client
scanoria-verify rapport.json --key appliance.pem --require-passed
```

## 9. Notifications

**My notifications**: subscribe to events of the projects you care about
(new critical finding, failed verdict, exception about to expire…). The
available channels (e-mail, webhook, chat) are configured by the
administrator.

## 10. Developer kit

The project page offers a kit to download: a gitleaks pre-commit hook with
the project configuration, a local `scanoria-scan` client and SARIF viewer
settings for your editor. It catches a secret before it is even pushed.

## 11. Finding your way in the console

- **Global search**: `Ctrl+K` (`⌘K` on a Mac), or the *Search* button at the
  top of the menu, finds a page, a project, a recent scan, an open finding or
  a glossary term. It also offers actions: *Start a scan…* (pick the project,
  then the usual launch dialog), critical findings, secrets found, theme,
  language and density. The last items opened come first (*Recent*, kept by
  the browser only). Outside a text field, `g` then a letter opens a page:
  `d` dashboard, `p` projects, `a` scans, `r` findings, `c` catalogue.
- **Display**: the sun and moon button in the header picks the theme
  (system, light, dark) and density (comfortable, compact). The browser
  remembers the choice.
- **Glossary**: a word with a dotted underline, or the help icon next to a
  title, shows its definition on hover; the **Glossary** page lists them all.
- **Errors**: an error message gives the likely cause, what to do, a
  diagnostic command to run on the appliance (to pass on to the
  administrator) and a link to the help section.
- **Dashboard**: the page shows what needs action first, and refreshes
  every minute.
  - *Overall health*: the appliance's state at a glance (*Good*, *Needs
    attention* or *Critical*, with a score out of 100) and the three main
    reasons, each linking to the page where it is handled; the other points
    expand below. It covers services, disks, certificate, smoke tests,
    malicious packages, secrets to revoke, critical and high findings,
    quality gate verdicts, feed age, module health and backups.
  - *Alerts*, only when there are some: projects newly affected after a
    database update, a vulnerable part of the appliance, a failing canary,
    backups to fix (administrators).
  - *Key figures*: findings to fix by severity, projects by the last verdict
    of their quality gate, scans finished over 24 hours, high-risk watch
    advisories of the week. Each tile opens the page behind the figure.
  - *Most exposed projects*: verdict, critical and high findings, trend of
    open findings over 30 days and change over the period; hovering the
    curve gives one day's values. Next to it, the *latest scans*.
  - *Appliance*, at the bottom: name, version and available update,
    certificate, firewall, services, disks and smoke tests.

  As long as no project exists, the figures give way to the first steps:
  add a project, open the catalog.

  ![Dashboard](captures/tableau-de-bord/clair.webp)
- **Findings**: *Group by* file, module or severity gives each group's
  counts; clicking a group filters the list.
- **Scan**: the timeline shows when each module ran and for how long, live
  during the scan.
