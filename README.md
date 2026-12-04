<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <img alt="Ferrum Governance and Risk: risks, controls, policies and findings in one register" src="docs/assets/banner-light.svg" width="100%">
</picture>

<br>

[![Version](https://img.shields.io/badge/version-0.13.1-7c3aed?style=flat-square)](CHANGELOG.md)
[![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-blue?style=flat-square)](LICENSE)
[![Ferrum platform](https://img.shields.io/badge/runs%20on-Ferrum-2f5bea?style=flat-square)](https://github.com/CBFerrum/Ferrum)
![Rust](https://img.shields.io/badge/Rust-server-b7410e?style=flat-square&logo=rust)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-data-336791?style=flat-square&logo=postgresql&logoColor=white)
![React](https://img.shields.io/badge/React%20%2B%20TypeScript-interface-149eca?style=flat-square&logo=react&logoColor=white)

### Know your risks, prove your controls work, and keep people reading the rules.

Ferrum Governance and Risk is for security, compliance and operations teams who run their risk register, control
tests, policies and audit findings in spreadsheets and shared folders. It scores each risk three ways, ties it to
the controls that keep it down, asks for evidence before a control counts as working, and records who accepted
what and until when. It ships no control frameworks: a control names the framework requirements it answers as text.

[💡 Why](#-why-governance-and-risk) · [📸 Screenshots](#-screenshots) · [✨ Features](#-features) · [📊 Compare](#-how-it-compares) · [📍 Roadmap](#-roadmap) · [🚀 Install](#-install) · [🔧 Develop](#-develop)

</div>

## 💡 Why Governance and Risk

- 🎯 **Three scores, not one.** Every risk is scored before controls, with them, and as targeted. The app refuses
  a score that makes no sense, such as controls that make a risk worse.
- 🧪 **A control is effective only with proof.** A control counts as working while its latest test passed, carried
  evidence, and is still current. Upkeep marks stale ones for a new test.
- 🔏 **Accepting risk is a decision.** A risk above your tolerance is accepted only with an acceptance, approved by
  someone who does not own the risk, for a stated time. When it ends, the risk is open again.
- 📜 **Policies by revision.** Publishing new text makes a new revision, keeps the text as published, and asks
  everyone to acknowledge it again.
- 🏠 **Self-hosted and open source.** AGPL-3.0, on your own server and database.
- 🧩 **Framework neutral.** No ISO, SOC 2 or NIST text is bundled and no certification is claimed. A control names
  the requirements it answers by their identifiers, so you use the framework your auditor does.
- 🌍 **One platform.** The same records, roles, activity trail, search and assistant as the rest of Ferrum.

## 🎯 At a glance

| | |
|---|---|
| **Version** | 0.13.1 (package `grc` 0.11.2; platform `>=0.4.0, <0.5`) |
| **Dashboard** | 1 shipped dashboard ("Risk and compliance": 4 number cards, a heat map, 3 charts), also opened inside the app |
| **Kind** | Own interface at `/grc/`, plus Ferrum's generic records screens for every entity |
| **What it adds** | 18 entities and a settings record (Business Process, Continuity Plan, Plan Test, Incident, Notice Rule, Risk, Threat, Vulnerability, Control, Control Test, Framework, Requirement, Assessment, Risk Acceptance, Policy, Policy Acknowledgement, Attestation, Finding), 10 child tables, 3 roles, 1 menu module, 3 numbered record types |
| **Depends on** | Ferrum core only |
| **Works with** | The Ferrum assistant, activity trail, notifications and Studio; no other app is required |
| **Languages** | English, Arabic (right to left), Hindi; a workspace can change any interface word |
| **Tests** | 8 Rust tests (one walks a whole security programme end to end, one the dashboard) and 11 interface tests |
| **Licence** | AGPL-3.0-only |

## 📸 Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-home-dark.webp">
  <img alt="Governance and Risk home" src="docs/assets/screens/grc-home-light.webp" width="100%">
</picture>

**🛡️ The register**<br><sub>See open findings, controls waiting for a test, the risks with the worst first, and the policies in force.</sub>

<table>
<tr>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-risk-list-dark.webp"><img alt="Risk register" src="docs/assets/screens/grc-risk-list-light.webp"></picture>
<p><b>📋 Risk register</b><br><sub>Browse, search and filter risks by score, level, owner and treatment.</sub></p>
</td>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-risk-detail-dark.webp"><img alt="Risk record" src="docs/assets/screens/grc-risk-detail-light.webp"></picture>
<p><b>🎯 Risk record</b><br><sub>Score one risk three ways, name its controls and choose how it is treated.</sub></p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-control-list-dark.webp"><img alt="Controls" src="docs/assets/screens/grc-control-list-light.webp"></picture>
<p><b>🧰 Controls</b><br><sub>See each control's status, last test and whether it is effective now.</sub></p>
</td>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-control-tests-dark.webp"><img alt="Control tests" src="docs/assets/screens/grc-control-tests-light.webp"></picture>
<p><b>🧪 Control tests</b><br><sub>See which controls have been tested, by whom, and how they fared.</sub></p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-policy-list-dark.webp"><img alt="Policies" src="docs/assets/screens/grc-policy-list-light.webp"></picture>
<p><b>📜 Policies</b><br><sub>See each policy's owner, revision and state.</sub></p>
</td>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-policy-detail-dark.webp"><img alt="Policy record" src="docs/assets/screens/grc-policy-detail-light.webp"></picture>
<p><b>📖 Policy record</b><br><sub>Read a policy as published and acknowledge it with one click.</sub></p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-finding-list-dark.webp"><img alt="Findings" src="docs/assets/screens/grc-finding-list-light.webp"></picture>
<p><b>🔎 Findings</b><br><sub>Track what a review or a test found until each finding is closed with its fix.</sub></p>
</td>
<td width="50%" valign="top">
</td>
</tr>
</table>

<table>
<tr>
<td align="center" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-home-phone-dark.webp"><img alt="Register home on a phone" src="docs/assets/screens/grc-home-phone-light.webp" width="260"></picture>
<p><b>📱 Register on a phone</b></p>
</td>
<td align="center" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/grc-risk-list-phone-dark.webp"><img alt="Risk register on a phone" src="docs/assets/screens/grc-risk-list-phone-light.webp" width="260"></picture>
<p><b>📱 Risks on a phone</b></p>
</td>
</tr>
</table>

## ✨ Features

### 🏗️ Continuity

- **Business Process.** Something the organisation does that must keep running: owner, criticality, what stops
  when it stops, and its recovery objectives in hours (how soon it must run again, how much recent data it can
  lose, after how long the harm cannot be undone; the first no longer than the last). Keep people's phone numbers
  out of its free text.
- **Continuity Plan.** How the processes it covers are kept running or brought back: owner, status (Draft, In
  Force, Retired), each process once, the plan's document, and how often it is tested (default 365 days).
- **Plan Test.** A test of a plan in force on a day (Walkthrough, Tabletop, Simulation, Full) with its result,
  evidence (a Passed result needs a file), how long recovery took, and whether that met the shortest recovery time
  of the plan's processes. Who tested it is filled in.
- **Current.** A plan is current while its latest test by day passed and is within its interval; upkeep ages it,
  and the home page lists plans in force that need a test.

### 🚨 Incidents

- **Incident.** Something that happened and harmed, or could have harmed, the organisation or the people whose
  data it holds: kind (Security, Data Breach, Operational, Other), severity, owner, when it was detected,
  contained and resolved, whether personal data was affected and how many people, the risk it relates to, and
  what was learned. Numbered `INC-2026-0001`. Contained and Resolved are dated when set; a resolved incident says
  what was learned; times must run in order, and nothing is detected in the future.
- **Notice rules are data.** Who must be told and within how many hours of detection is a Notice Rule the
  workspace keeps (from a severity up, optionally only when personal data was affected). No deadline of any
  country ships: enter your own, or install an add-on that seeds them.
- **Notices.** Each incident gets a row per rule that applies, with its deadline; mark each sent with a
  reference. A sent notice stays even if its rule is switched off later; an unsent one whose rule no longer
  applies goes. The incident shows its next unsent deadline.
- **Overdue.** Upkeep marks an incident whose next deadline has passed unsent and tells its owner, once per
  deadline. The home page lists open incidents first, overdue ones at the top.
- **Sensitive.** Reads of incidents are recorded on the activity trail unless the workspace says otherwise. Keep
  people's names out of the description (the erasure cannot find free text); use People Affected for the count.
- A finding can name the incident that showed it.

### 🎯 The risk register

- **Risk.** Something that could go wrong, with a title, description, category (Strategic, Operational, Financial,
  Compliance, Security, Reputational), an owner, a review-by date and a number such as `RSK-2026-0001`.
- **Three scores.** Inherent (before controls), current (with them) and residual (as targeted). Each is
  likelihood times impact on the workspace's matrix (five by five unless the settings say otherwise, so from 1 to
  25). The three scores are worked out for you.
- **Level.** Low, Medium, High or Critical, taken from the current score and the matrix's bands (by default: up to
  4, 5 to 9, 10 to 16, 17 and over). Changing the bands re-levels every risk at once.
- **Sense checks.** Likelihood and impact are from 1 to the scale. Controls never make a risk worse than it is without
  them, and the target is never worse than the risk now. The form refuses anything else, with the reason.
- **Treatment.** Open, Mitigate, Accept, Avoid or Transfer.
- **Mitigate** names the controls that do it: a table of controls on the risk. A mitigated risk with no
  controls is refused.
- **Accept** above the tolerance only with an approved acceptance. The tolerance is a setting (default 6), a score on the matrix. Lowering it does not reopen risks already accepted without an acceptance.
- **Worst first.** The home page lists risks by level, then by score.
- **Causes and stakes.** A risk lists the threats that could cause it and the vulnerabilities they would use,
  each from the workspace's own short library (each once on a risk; one switched off is not added, and stays
  where it was), and the assets at stake, typed as names. Do not write people's names into an asset.

### 🔏 Risk acceptance

- **Risk Acceptance.** Says why a risk above the tolerance is taken on, and until when. It starts as a Draft and
  needs an expiry day after today. Numbered `ACC-2026-0001`.
- **Accept It, Reject It.** Only a Risk Approver decides, and never the risk's owner. Accepting sets the risk's
  treatment to Accept and records the approver and the day.
- **Revoke It.** A Risk Approver can take an accepted risk back. The risk is open again, unless another
  acceptance still holds it.
- **Expiry.** At the next upkeep an accepted risk whose day has passed becomes Expired and the risk is open
  again, unless another acceptance still holds it or its treatment was changed meanwhile (Mitigate, Avoid or
  Transfer stay as chosen). An acceptance whose day has passed cannot be accepted.
- **Decided is kept.** Once accepted, rejected, revoked or expired, an acceptance keeps its risk, its reason and its
  day, whoever edits it (an administrator too): what the approver decided on is what stands. Propose a new one.
- **People are told.** The risk's owner and the approver get a message (e-mail, else in the app) the reminder days
  before an accepted acceptance ends, and when it has ended. Each once.
- **States.** Draft, Accepted, Rejected, Revoked and Expired.

### 🧰 Controls and tests

- **Control.** What is done to keep a risk down: a unique name, category (Policy, Process, Technical, Physical),
  owner, status (Planned, In Place, Retired), the framework requirements it answers (identifiers as text) and a
  description.
- **Control Test.** A test of a control on a day, with a result (Effective, Partially Effective, Ineffective),
  who tested it (filled in for you), notes and evidence.
- **Rules a test must follow.** The control must be In Place. The day cannot be in the future. An Effective
  result needs evidence: at least one evidence row with its file attached.
- **Evidence.** A table of titled files on the test.
- **Standing.** The control shows its last test day, last result and whether it is effective. It is effective
  while its latest test by day was Effective and is still current.
- **Stale tests.** A test is current for the number of days in the settings (default 365). Upkeep marks a control
  whose latest test has gone stale as no longer effective, so it appears in "Controls to test".

### 📚 Frameworks and requirements

- **Framework.** A set of requirements the organisation answers to: a unique name, edition, publisher, source
  link, description, and a switch to turn it off (its requirements can then not be newly mapped; mappings already
  made stay).
- **Requirement.** One requirement of a framework, or a heading that groups others (Assessable off): a reference
  unique in its framework, a title, text, and the reference it sits **Under**. The tree is by reference, so a sheet
  can bring a framework in: parents first; a child before its parent comes back in the import's errors. Nothing
  can sit under itself, and a requirement that a control maps or that others sit under keeps its framework and
  reference (its words may change).
- **A control's requirements.** A table on the control: each requirement once, never a heading, never one of a
  framework switched off. The old References field stays for free notes.
- **Shipped.** `grc_lib_nist_csf`: the functions and categories of the NIST Cybersecurity Framework 2.0,
  identifiers and titles, from NIST's public-domain catalog. Install it in a workspace as any package.
  Frameworks whose text belongs to their publishers are not shipped: bring them in from a sheet under your own
  licence.

#### Writing a framework library

A library is a package that depends on `grc` and carries only `seed:` records. Seeds are made once by their key,
and a workspace's edits to them stay. Publish one only for a framework whose terms allow it, and say those terms in
its `description` and `source_url`.

```yaml
package: grc_lib_example
version: 0.1.0
label: "Example framework"
description: "A made-up framework, and the terms it may be copied under"
depends: [grc]
seed:
  - entity: Framework
    key: [framework_name]
    records: [{framework_name: Example Framework, edition: "1"}]
  - entity: Requirement
    key: [framework, ref]
    records:
      - {framework: "@Framework:framework_name=Example Framework", ref: "1", title: Governance, assessable: false, sort_order: 1}
      - {framework: "@Framework:framework_name=Example Framework", ref: "1.1", title: A policy exists, parent_ref: "1", sort_order: 2}
```

### 📋 Assessments

- **Assessment.** How the organisation stands against one framework, as of a day: a title, the framework, an
  owner, a due day and a number such as `ASM-2026-0001`. It opens with a row per assessable requirement.
- **What the controls say.** Each row shows the in-place controls mapped to its requirement and what they say:
  all effective, Compliant; none, Non-Compliant; some, Partially Compliant; none mapped or in place, nothing.
- **The result is a person's.** Each row's result (Compliant, Partially Compliant, Non-Compliant, Not
  Applicable) and note. **Use What the Controls Say** fills only rows not assessed yet; nothing overwrites a
  result someone entered.
- **Refresh It** adds rows for requirements the framework gained and updates what the controls say. Rows come
  from the framework: a person cannot add or remove them.
- **Counts and coverage.** Each result counted; coverage is compliant out of the requirements that apply.
- **Complete It** when every requirement is assessed: dated, and kept as it was, even when a control goes stale
  later. The list of assessments is the coverage across frameworks; the home page shows those in progress.

### 📜 Policies

- **Policy.** A unique title, owner, text (markdown), a review-by date and a state (Draft, Published, Retired).
- **Publish It.** Publishes the text. If the text changed, the policy moves to its next revision and keeps the
  text as published, with the day. Publishing the same text again is refused.
- **I Have Read It.** A person acknowledges the current revision once. A second try says it is done already.
- **Policy Acknowledgement.** A record of who read which revision and when. People cannot edit it.
- **Retire It.** A retired policy is no longer read.
- **Policy Reader.** A role that reads only published policies and sees its own acknowledgements.
- **Asked to acknowledge.** A policy may name an audience role and the days people have (default 14). Publishing a
  revision asks each active holder of the role once (an Attestation, due on that day) and tells them; the asks of
  earlier revisions are withdrawn. The answer says how many were asked: 0 means nobody holds the role, or the name
  is not a role. Give the audience's people Policy Reader too, or they are asked about a policy they cannot open.
- **Who has not.** Attestations still Due are the people who have not acknowledged; a Risk Manager lists and
  exports them, a reader sees only their own, on the home page under "To acknowledge".
- **Joiners, leavers, reminders.** Upkeep asks people who join the role later (their day counts from then),
  withdraws the asks of people who left it or were deactivated, reminds once the reminder days before the day, and
  marks a late ask overdue. Acknowledging closes the ask; retiring the policy withdraws the open ones.
- **Once.** One acknowledgement per person and revision, and one ask, each kept by a unique key.
- **Revision rule.** A person has acknowledged a policy when they acknowledged its current revision, so a new
  revision asks everyone again.

### 🔎 Findings

- **Finding.** Something a review or a test found wrong: title, severity (Low, Medium, High, Critical), the
  control and risk it concerns, an owner, a due day and a number such as `FND-2026-0001`.
- **States.** Open, Remediating, Closed.
- **Overdue.** Upkeep marks a finding left open past its day as overdue. Closed, it is no longer overdue.
- **Its owner is told.** The reminder days before a finding is due, and when it goes overdue, each once. A closed
  finding is nobody's errand.
- **Closing needs a fix.** A closed finding must say how it was fixed in Remediation.
- **Steps.** The plan of a fix: steps, each with an owner, a day and a done mark, dated on the day it is ticked
  (untick it and the date goes). A finding closes only when every step is done.
- **Retest.** A finding can require one: it then closes only with a test of its own control, made on or after the
  day the finding was raised, that found the control effective. The retest is an ordinary control test, so it also
  keeps the control shown as effective.

### ⚙️ Settings

| Setting | What it does |
|---|---|
| **Tolerance** | The highest score that is accepted without a risk acceptance (default 6). |
| **Scale** | Likelihood and impact are each scored from 1 to this, 2 to 10 (default 5). It cannot shrink below a score a risk holds: lower those first. |
| **Medium from, High from, Critical from** | The current scores at which a risk becomes Medium, High and Critical (default 5, 10, 17), rising and no higher than the scale squared. |
| **Test every (days)** | How long a control's test counts as current (default 365). |
| **Reminder days** | How many days before an acceptance ends and before a finding is due their people are told (default 14; 0: no reminders; the notices when it has ended or is overdue still go). |

### 🔐 Roles and access

- **Risk Manager.** Keeps the register, controls, tests, acceptances in draft, policies and findings, and the settings.
  Exports risks, controls, tests, findings and acknowledgements.
- **Risk Approver.** Decides acceptances. Reads risks and controls.
- **Policy Reader.** Reads published policies and acknowledges them.
- **Separation of duties.** The owner of a risk cannot approve taking it on. Nobody but an approver decides.
- **Audit trail.** Every change to every record is kept by the platform.
- **People's data.** The package declares where it keeps addresses: risk, control, finding and policy owners,
  testers, approvers and who acknowledged a policy. An erasure blanks a policy's owner; the others are kept as the
  record of a decision, a test or a review, and named in the answer. These reasons are the product's default; a
  workspace whose own duty differs should say so to its people and change it.
- **Hand-over.** When someone leaves, their risks, their planned and in-place controls, their open findings and their
  draft and published policies pass to whoever takes over.

### 📈 Risk overview and dashboard

- **A page in the app.** People who may read risks get a **Risk overview** link on the home page; it opens the "Risk and compliance" dashboard inside GRC, with each figure read as the viewer, and a **Print** button prints it from the browser. Someone who may not read risks does not see the link.
- **Figures.** Number cards for high and critical risks, overdue findings, controls not effective and acceptances ending within 30 days; a risk heat map (current likelihood by current impact); charts of risks by level, open findings by severity and controls by last test result.
- **Shared with roles.** The dashboard is shared with Risk Manager and Risk Approver (Studio is part of the platform). A figure whose records the viewer may not read is left out, never shown as zero: the approver sees no finding figure.

### 🌍 Interface

- **Its own pages.** `/grc/` shows four queues: open findings (overdue ones flagged), controls to test, risks
  worst first with a level colour, and policies with their revision.
- **Languages.** Arabic and Hindi words and names, with right-to-left layout.
- **Agents.** Every action declares what an agent may do with it. Completing an assessment, accepting a risk, publishing, acknowledging and retiring a policy stay a person's decision; revoking an acceptance and retiring a policy are destructive; publishing a policy is marked as an effect outside the installation. Nothing moves money.
- **Assistant.** The Ferrum assistant knows what the records mean and suggests questions such as "What are our
  highest risks after their controls?" and "Who has not acknowledged the current revision of a policy?"
- **Phone.** The pages work on a phone's browser.

## 🧭 How it works

```mermaid
flowchart LR
    R["Risk"] -->|"treatment: Mitigate"| C["Controls"]
    C -->|"tested with evidence"| T["Control Test"]
    T -->|"effective and current"| E["Control effective"]
    R -->|"above tolerance"| A["Risk Acceptance (draft)"]
    A -->|"Accept It by an approver"| AC["Accepted until a day"]
    AC -->|"Expired or revoked"| R
    T -->|"a gap is found: record it"| F["Finding"]
    F -->|"Closed with a fix"| D["Done"]
```

A risk is mitigated by controls that are tested, or accepted for a time by someone who does not own it. A gap that a test
or a review finds is recorded as a finding, which an owner closes with a fix. Upkeep keeps the clock: it expires
acceptances, marks stale controls and flags overdue findings.

```mermaid
flowchart LR
    P["Policy (draft)"] -->|"Publish It"| V["Published, revision n"]
    V -->|"I Have Read It"| K["Acknowledgement of revision n"]
    V -->|"New text, Publish It"| W["Published, revision n+1"]
    W -->|"its audience asked again"| K
    V -->|"Retire It"| X["Retired"]
```

Each person acknowledges each revision once. New text means a new revision and a new round.

## 🧱 Data model

| Entity | What it is | Key fields or states |
|---|---|---|
| **Risk** | Something that could go wrong | Number, title, category, owner, three likelihood and impact pairs, three scores, level, treatment, controls, threats, vulnerabilities, assets, review by |
| **Threat**, **Vulnerability** | The workspace's libraries of causes and weaknesses | Name, description, disabled |
| **Control** | What keeps a risk down | Name, category, owner, status (Planned, In Place, Retired), references, requirements, last tested on, last result, effective |
| **Framework** | A set of requirements | Name, edition, publisher, source link, description, disabled |
| **Requirement** | One requirement or heading | Framework, reference, title, text, under, assessable, sort order |
| **Assessment** | A framework assessed as of a day | Number, title, framework, owner, due on, status (In Progress, Complete), completed on, rows (requirement, result, what the controls say, controls, note), counts, coverage |
| **Control Test** | A test on a day | Control, tested on, tester, result, evidence rows, notes |
| **Risk Acceptance** | A risk taken on for a time | Number, risk, justification, expires on, status, approver, decided on |
| **Policy** | What people follow | Title, owner, text, status, revision, published text, published on, review by |
| **Policy Acknowledgement** | Who read which revision | Policy, revision, person, acknowledged at |
| **Attestation** | One person asked to acknowledge one revision | Policy, revision, person, due on, status (Due, Acknowledged, Withdrawn), acknowledged at, overdue |
| **Business Process** | What must keep running | Name, owner, criticality, impact, recovery time, recovery point, longest outage (hours), depends on |
| **Continuity Plan** | How processes are kept running | Name, owner, status, processes, document, test every (days), review by, last tested on, last result, current |
| **Plan Test** | A test of a plan on a day | Plan, tested on, tester, kind, result, recovered in hours, met recovery time, evidence, notes |
| **Incident** | Something that happened | Number, title, kind, severity, owner, detected, contained and resolved at, status, personal data affected, people affected, risk, notices (rule, recipient, due at, sent at, reference), next notice due, notice overdue, lessons |
| **Notice Rule** | Who is told, within how many hours | Name, recipient, hours, personal data only, from severity, disabled |
| **Finding** | A gap a review or test found | Number, title, severity, control, risk, owner, due on, status, remediation, steps (title, owner, due on, done, done on), retest required, retest, overdue |
| **Governance Settings** | Workspace settings | Tolerance, test interval, scale and level bands, reminder days |
| Control on a risk (child) | A control named by a risk | Control |
| Evidence (child) | A file on a test | Title, file |

| Role | What it can do |
|---|---|
| **Risk Manager** | Keeps risks, controls, tests, acceptances in draft, policies, findings and the settings |
| **Risk Approver** | Accepts, rejects or revokes acceptances; reads risks and controls |
| **Policy Reader** | Reads published policies and acknowledges them |

The app ships no reports and no print formats. Use the platform's report builder and Studio for those. Upkeep
(on a schedule) expires acceptances, marks stale controls and flags overdue findings.

## 🔌 Integrations

| With | How | Needs |
|---|---|---|
| **Ferrum platform** | Roles, activity trail, search, notifications, the assistant, Studio and the report builder | Platform core |
| **Customize and Studio** | Add fields to any record, rules, automations and your own reports | Studio rights |
| **IT Service Management** | `grc_itsm`: an asset on a risk and a control can name a configuration item | Both packages installed; opening the item needs ITSM's rights |
| **Other Ferrum apps** | Records live in one database, so a report or automation can read them | None |
| **Framework libraries** | `grc_lib_nist_csf`, and any library written as seed records | The package installed |
| **Outside systems** | None yet: no cloud, identity or ticketing connector | Planned |

## 📊 How it compares

Compared with ServiceNow GRC (Integrated Risk Management), Archer, MetricStream, Vanta and Drata
(compliance automation, treated as one column), and Eramba (open source).

| Capability | Ferrum GRC | ServiceNow | Archer | MetricStream | Vanta / Drata | Eramba |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| Risk register with scoring | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Inherent, current and residual scores | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| Custom matrices and scales | 🟡⁸ | ✅ | ✅ | ✅ | 🟡 | 🟡 |
| Assets, threats and vulnerabilities on risks | 🟡¹⁰ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| Control library with owners and status | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Control tests that need evidence | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Frameworks and requirements with control mapping | 🟡¹ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Compliance assessment and coverage across frameworks | 🟡⁹ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Automated evidence from cloud, identity and code systems | ❌ | 🟡 | 🟡 | 🟡 | ✅ | ❌ |
| Risk acceptance with approver and expiry | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| Several approvers and reminders before expiry | ❌ | ✅ | ✅ | ✅ | 🟡 | 🟡 |
| Policy revisions kept | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Acknowledgement of each revision | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 |
| Attestation campaigns with audience and reminders | 🟡⁷ | ✅ | ✅ | ✅ | ✅ | 🟡 |
| Findings with owner, severity and due day | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| Remediation plans with milestones and retest | 🟡² | ✅ | ✅ | ✅ | 🟡 | 🟡 |
| Audit engagements and auditor access | ❌ | ✅ | ✅ | ✅ | ✅ | 🟡 |
| Vendor and third-party risk | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Business continuity and impact analysis | 🟡¹² | ✅ | ✅ | ✅ | ❌ | ✅ |
| Incident and breach register | 🟡¹¹ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| Trust centre and security questionnaires | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ |
| Heat maps, dashboards and board reports | 🟡³ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Shared platform with IT, HR and asset records | 🟡⁴ | ✅ | 🟡 | 🟡 | 🟡 | 🟡 |
| Self-hosted | ✅ | ❌ | ✅ | 🟡⁵ | ❌ | ✅ |
| Open source | ✅ | ❌ | ❌ | ❌ | ❌ | 🟡⁶ |

¹ Frameworks and requirements as records, mapped from controls; one library shipped (NIST CSF 2.0 functions and categories); no mapping between frameworks.
² Steps with owners and days, and a required retest; no reminders or approval per step.
³ Heat map and dashboard in Studio and in GRC's overview; printed from the browser; no board-pack document.
⁴ Same platform and database as the other Ferrum apps; no connector that collects evidence from them yet.
⁵ On-premises or private cloud options exist for some products.
⁶ Eramba has a free community edition and a paid enterprise edition.
⁷ The audience is one role per policy and a revision is the campaign; no audience by team or list of people yet.
⁸ One matrix per workspace with four levels; its size and the levels' edges are settings, with no axis labels.
⁹ Assessments of a framework with results beside what the controls say, counts and coverage; no scores, maturity levels or implementation groups.
¹⁰ Threats and vulnerabilities as the workspace's libraries, assets as names or ITSM configuration items; nothing scores a risk from them.
¹¹ Incidents with notices from the workspace's own rules and an overdue mark; no public breach notice, affected-person list or link to ITSM incidents.
¹² Processes with recovery objectives, plans and plan tests that go stale; no exercises with tasks, contact trees or dependency graphs.

### 🏆 Where Governance and Risk stands out

- 🔏 **Accepting risk is a controlled decision** with an approver who is not the owner, a reason and an expiry that
  reopens the risk by itself.
- 🧪 **Evidence is required**, and a control stops counting as working when its test goes stale.
- 📜 **Revision-aware policies**: new text means a new revision and a new round of acknowledgements.
- 🧩 **Framework neutral**, with no bundled text to license and no certification claimed.
- 🏠 **Self-hosted, open source, one platform**, with the activity trail, roles and assistant of the rest of Ferrum.
- 🌍 **Arabic and Hindi**, right-to-left layout.

### 🚧 Where the leaders are still ahead

- 📚 **More framework libraries**, mapping between frameworks, and assessment of coverage across them.
- 🤖 **Automated evidence** and continuous control monitoring from cloud, identity, HR and code systems.
- 🧑‍⚖️ **Audit engagements** with an auditor portal, request lists and sampling.
- 🏢 **Vendor risk**, and continuity exercises with tasks and contact trees.
- 📈 **Reports**: heat maps, coverage and board packs.
- 🧮 **Risk depth**: assets, threats, vulnerabilities and several matrices with labelled axes.

> [!NOTE]
> Leader columns are from public product information as of November 2026 and may change.

## 📍 Roadmap

### ✅ Recently shipped

- [x] **0.13.1.** The risk dashboard opens inside the app as a Risk overview page, with a Print button.
- [x] **0.13.0.** A shipped "Risk and compliance" dashboard: number cards, a risk heat map and charts, each person seeing only what they may read.
- [x] **0.12.1.** Every action says what an agent may do with it.
- [x] **0.12.0.** Every action's contract says its effect and what it returns.
- [x] **0.11.0.** Business continuity: processes with recovery objectives, plans, and plan tests that go stale.
- [x] **0.10.0.** An incident and breach register, with notice deadlines kept as rules and the owner told when one passes.
- [x] **0.9.0.** Threats, vulnerabilities and assets on a risk; the ITSM connector for configuration items.
- [x] **0.8.0.** Compliance assessments: a result per requirement beside what the controls say, and coverage.
- [x] **0.7.0.** Frameworks and requirements as records, controls mapped to them, libraries as packages of seed records.
- [x] **0.6.0.** A finding's fix as steps with owners and days, and a retest of its control before it closes.
- [x] **0.5.0.** The matrix as settings: its size and the levels' bands, risks re-levelled when they change.
- [x] **0.4.0.** Policies ask an audience role to acknowledge each revision by a day, remind them, and list who
  has not.
- [x] **0.3.0.** A decided acceptance keeps its terms; expiry keeps a treatment chosen since; people are told
  before acceptances end and findings fall due; its people's data declared and handed over.
- [x] **0.2.0.** Upkeep runs one workspace at a time, on whichever replica is free; needs Ferrum 0.4.0.
- [x] **0.1.18.** What is dated or checked "today" is on the workspace's day, not the UTC day.
- [x] **0.1.17.** Rebuilt on Ferrum-Frontend 06bd1a2: its start through `mountApp`.
- [x] **0.1.16.** Rebuilt on the tuned design system: better menu icons, a lighter first page, cleaner print.
- [x] **0.1.15.** The redesigned interface with shaped loading, told-apart states and the work-home pattern.
- [x] **0.1.14.** Names of the models, fields and menus in Arabic and Hindi.
- [x] **0.1.13.** The assistant knows the records and suggests questions.
- [x] **0.1.12.** Its own words in Arabic and Hindi.
- [x] **0.1.0.** Risks on a matrix with treatment and acceptance, controls tested with evidence, policies acknowledged by revision, and findings.

### 🔜 Next up

- [ ] **Several approvers** on an acceptance.
- [ ] **Reports**: control coverage and an export for auditors (the risk heat map and overdue findings are on the dashboard).
- [ ] **Test assignment.** A test due on a day for a named tester.

### 🔭 Later

**Risk depth**
- [ ] Key risk indicators.

**Evidence and monitoring**
- [ ] Evidence collected automatically from other apps and from cloud, identity and repository systems.
- [ ] Recurring compliance tasks with owners, reminders and evidence.
- [ ] People compliance from HR and learning records.

**Audit and findings**
- [ ] Audit engagements: auditor access for a time, request lists, sampling and workpapers.
- [ ] Scoping by business unit, and delegated risk owners.

**Wider governance**
- [ ] Vendor and third-party risk with questionnaires and reassessment.
- [ ] Trust centre and security-questionnaire answering.

## 🚀 Install

Governance and Risk is a native Ferrum app, compiled into the Ferrum server. A workspace gets it from the App
Manager or the store. It needs platform `>=0.4.0, <0.5` and nothing else: it depends on Ferrum core only.

1. Install Governance and Risk.
2. Open Governance Settings: set the tolerance (the highest score accepted without an acceptance) and how many
   days a control's test counts as current.
3. Give people the roles: Risk Manager, Risk Approver and Policy Reader. Use a different person as approver from
   a risk's owner.
4. Add your controls and set them In Place. Write the identifiers of the framework requirements each answers.
5. Add risks, score them, and link controls to the ones you mitigate.
6. Publish your policies and ask people to open `/grc/` and press I Have Read It.

## 🔧 Develop

```bash
# server (needs a PostgreSQL role that is not a superuser, so row-level security applies)
export FERRUM_GRC_TEST_DATABASE_URL=postgres://ferrum:ferrum@localhost:5432/ferrum_grc_test
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The interface is built with Ferrum-Frontend, checked out next to this repository as `../ferrum/web`:

```bash
cd ui
npm run build       # writes ui/dist, which is committed and embedded by build.rs
npm run check
npm run typecheck
npm test
```

`tests/grc_it.rs` walks a security programme: controls tested and their standing going stale, risks scored and
refused when they make no sense, an acceptance approved, expired, revoked and rejected, a policy published twice
and acknowledged, findings overdue and closed, and who may do what.

## 📂 Project layout

```
app.yaml                      the app's manifest (version, roles, shell entries, assistant notes)
Cargo.toml, build.rs          the Rust crate; build.rs embeds packages/ and ui/dist
src/
  lib.rs                      registers the package, hooks and the upkeep
  risks.rs                    scoring, treatment rules, acceptances and their expiry
  controls.rs                 tests, standing, stale controls and findings
  policies.rs                 publish, revisions, acknowledgement, retire, and the audience's asks
packages/grc/                 entities, roles and the menu module
ui/src/                       the interface at /grc/ (home queues, locales ar and hi)
tests/grc_it.rs               the security-programme walk
docs/PROVENANCE.md            where the design comes from
```

## 📜 Changelog

Every release is described in [CHANGELOG.md](CHANGELOG.md).

## 🤝 Contributing

Issues and pull requests are welcome at [github.com/CBFerrum/ferrum-app-grc/issues](https://github.com/CBFerrum/ferrum-app-grc/issues).
Run the checks in [Develop](#-develop) first.

## 📄 License

AGPL-3.0-only. See [LICENSE](LICENSE).

<div align="center">

<sub>Part of <a href="https://github.com/CBFerrum/Ferrum">Ferrum</a>, the open business platform · Made with 🦀 Rust and 🐘 PostgreSQL</sub>

</div>
