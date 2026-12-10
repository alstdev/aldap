# Personal data: the rules ALDAP relies on

A memo for the people who deploy ALDAP, not legal advice. It lists the rules that the
personal-data functions of `SPEC.md` §27 follow, and what stays the responsibility of the
company. ALDAP gives tools and warnings; it does not know what documents, contracts and legal
grounds a company has.

Lines marked ⁉️ were not checked against the official text when this file was written; Stage 30
checks them before the functions are built.

## What counts as personal data here

In the `vault` and `standalone` modes ALDAP holds data about people: names, user names, e-mail
addresses, phone numbers, positions, group membership, custom fields, sign-in history and
addresses, SSH public keys. Password hashes, 2FA secrets and NT hashes are secrets about a
person and are deleted first (`SPEC.md` §27.5).

## Law of Ukraine «On Personal Data Protection» (No. 2297-VI)

| Article | What it asks for | Where in ALDAP |
|---|---|---|
| Art. 8 | The rights of the person: to know what is processed and to get access to it; an answer to a request within 30 calendar days; to ask for a change or destruction of the data; to object | «My data», the copy of the data, requests with a due date (§27.3, §27.4) |
| Art. 12(2) | The person is told who the controller is, what data is collected and why, who receives it and what the person's rights are | The data notice with automatic sections (§27.2) |
| Art. 6 ⁉️ | Data is adequate and not excessive for its purpose and is kept no longer than needed | The «personal data» mark of a field, retention terms (§25.5, §27.5) |
| Art. 15 ⁉️ | Data is deleted or destroyed when the term ends or the relation with the person ends, unless a law says otherwise | Planned deletion and anonymisation (§27.5) |
| Art. 10 ⁉️ | The staff of the controller use the data only for their duties | Roles, the access log (§21.1, §27.6) |
| Art. 24 ⁉️ | The controller protects the data from accidental loss and unlawful access | Encryption of the store, roles, events (§16, §21) |

## General Data Protection Regulation (EU) 2016/679

| Article | What it asks for | Where in ALDAP |
|---|---|---|
| Art. 5(1)(c), (e) | Data minimisation; storage limitation | Field marks, retention terms |
| Art. 13 | What to tell a person when the data is collected | The data notice |
| Art. 15 | Confirmation of processing, the purposes, the recipients, the storage period, the rights, a copy of the data | «My data», the copy of the data |
| Art. 16, 17, 21 | Rectification, erasure, objection | Requests; the decision is the administrator's |
| Art. 30 | The record of processing: the controller, purposes, categories of people and data, recipients, time limits for erasure, security measures | The register export (§27.7) |
| Art. 32 | Security of processing | Store encryption, 2FA of administrators, the access log |
| Art. 33 | A personal data breach is reported to the supervisory authority without undue delay and, where feasible, within 72 hours | Not in the application: see below |

## Choices made in ALDAP and their limits

- **The notice informs; it is not consent.** The button records that a person has read a
  version. Which legal ground the processing has is decided by the company.
- **The grace period (30 days by default).** Nothing is deleted at the moment an account loses
  access: a mistake must be reversible. During the period the account cannot sign in.
- **Anonymisation after 36 months by default.** ⁉️ The term follows the general three-year
  limitation period for civil claims; no rule was found that orders keeping the data, so the
  company sets the term it can justify.
- **«Who looked at my data» shows the date and the action, not the administrator's name.** ⁉️
  This follows the reading that a person is entitled to the dates and reasons of consultations
  and to staff names only where needed to exercise their rights (CJEU, C-579/21).
- **Backups and external logs.** ALDAP does not clean backup copies of the store, standard
  output, syslog or event files kept outside it. Data lives there until those copies are
  removed; the data notice says so.
- **Requests are never automatic.** A request to erase data opens a task for an administrator.
  The law allows keeping data that is still needed, for example for a dispute.

## What the company does outside the application

1. Names the controller and a contact for personal data questions and enters them in the
   settings.
2. Decides the legal ground of the processing and, where it is needed, records it in its own
   documents.
3. Has a written contract with any contractor who maintains the system.
4. Has a procedure for a data breach: who decides, who is told and when. ALDAP helps with the
   facts: events, the access log and the sign-in history show what was touched.
5. Keeps the backup copies of the store and the key halves apart, and deletes old copies by its
   own schedule.
6. Reviews this file when the laws change.
