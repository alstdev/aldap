# Personal data: the rules ALDAP relies on

A memo for the people who deploy ALDAP, not legal advice. It lists the rules that the
personal-data functions of `SPEC.md` §27 follow, and what stays the responsibility of the
company. ALDAP gives tools and warnings; it does not know what documents, contracts and legal
grounds a company has.

ALDAP gives a person what these rules require and nothing beyond it: what the law grants on
request is given on request; what the person must know without the name of an employee is
shown without the name.

## Sources and the date of the check

Checked on 2026-12-14 in the official texts:

- the Law of Ukraine «On Personal Data Protection» No. 2297-VI, as amended up to Law
  No. 4240-IX of 12.02.2025 (zakon.rada.gov.ua, document `2297-17`);
- the Typical procedure of processing personal data, approved by the order of the Ukrainian
  Parliament Commissioner for Human Rights No. 1/02-14 of 08.01.2014, as amended
  (zakon.rada.gov.ua, document `v1_02715-14`);
- EDPB Guidelines 01/2022 on data subject rights — Right of access, version 2.1
  (edpb.europa.eu).

No article of the GDPR was read in the official text: EUR-Lex cannot be read from the working
environment. GDPR rows without ⁉️ give the content as the EDPB guidelines state it; rows with ⁉️
were not checked. Draft law No. 8153 on personal data protection was being prepared for the
second reading on the date of the check and is not in force; this file is reviewed when a new
law is adopted.

## What counts as personal data here

In the `vault` and `standalone` modes ALDAP holds data about people: names, user names, e-mail
addresses, phone numbers, positions, units, group membership, custom fields marked «personal
data», SSH public keys, requests, records of acknowledgement and the log of actions with
personal data. Password hashes, 2FA secrets and NT hashes are secrets about a person: they
never leave the core and are deleted first (`SPEC.md` §27.5). ALDAP keeps no history of
sign-ins for this purpose.

## Law of Ukraine «On Personal Data Protection» (No. 2297-VI)

| Article | What it asks for | Where in ALDAP |
|---|---|---|
| Art. 6(3), 6(8) | Data is relevant, adequate and not excessive for its purpose and is kept no longer than needed | The «personal data» mark of a field, retention terms (§25.5, §27.5) |
| Art. 8(2) | The rights of the person: to know the sources, the location, the purpose and the controller; to know the third parties; access to one's data; an answer within 30 calendar days; to object; a motivated demand to change or destroy the data; to complain to the Commissioner or to a court | «Ваші права» in the notice, requests, the copy of data (§27.2–§27.4) |
| Art. 9 | The Commissioner is notified only of processing that carries a particular risk | Outside the application |
| Art. 10(3) | Employees use the data only within their duties | Roles, the log of actions with personal data (§21.1, §27.6) |
| Art. 11(1)(6) | The legitimate interest of the controller is a ground of processing | The ground stated in the notice; no consent is asked (§27.2) |
| Art. 12(2) | At collection the person is told about the controller, the composition and content of the data, the rights, the purpose and the recipients | The notice as a required step of the user page (§27.2) |
| Art. 15 | Data is deleted or destroyed when its term ends or the relation with the person ends, unless a law says otherwise | Planned deletion and anonymisation (§27.5) |
| Art. 16(4), 16(5) | A request names the full name, the place of residence and the identity document; it is studied within 10 working days and the person is told whether it will be satisfied; it is satisfied within 30 calendar days | A request on the user page is an additional way to ask; the terms «consider» and «fulfil» (§27.4) |
| Art. 17 | Access is not deferred for the person; a refusal names the official, the date and the reason | The letter that answers a written request, prepared outside ALDAP (§27.4) |
| Art. 18 | A refusal can be appealed to the Commissioner or to a court | «Ваші права», the text of a refusal (§27.4) |
| Art. 19 | Access of the person to their data is free of charge | No fee |
| Art. 20(3) | Untrue data is changed at once | The request «Виправити дані»; the administrator corrects the record |
| Art. 21(3) | The person is told within 10 working days about a change, deletion or destruction of their data or a restriction of access to it | «Зміни ваших даних» on the account page (§27.11) |
| Art. 24(1), 24(2) | The data is protected from loss and unlawful access; a responsible person or unit where the processing is subject to notification | Encryption of the store, roles, 2FA of administrators; the responsible person is the company's matter |

The law itself has no duty to notify anyone of a data breach and no duty to keep a log; both
the log and the record of breaches come from the Typical procedure.

## Typical procedure of processing personal data

| Item | What it asks for | Where in ALDAP |
|---|---|---|
| 2.1 | The controller defines the purpose, categories and composition of data, terms, transfers, access, protection and the procedure of the log | The register of processing (§27.7) |
| 2.3 | Processing is proportional to its purpose | Field marks, retention terms |
| 2.9 | The proof that the person was informed is kept for the whole period of processing | Records of acknowledgement kept until anonymisation (§27.2) |
| 2.12 | A demand to prohibit processing or to change data is considered within 10 days | The term «consider» of the requests other than a copy (§27.4) |
| 2.14 | A refusal comes with a motivated answer | The answer of a refusal (§27.4) |
| 2.16 | Data is deleted or destroyed so that it cannot be restored | The store file is rewritten after each deletion pass (§27.5) |
| 3.5 | A record of the employees who have access to the data | Administrators with roles in the register (§27.7) |
| 3.6 | Other employees have the right to full information only about their own data | The person sees the date, action and purpose of actions with their data in the copy, without the employee (§27.6) |
| 3.11 | A log of operations: the date, time and source of collection, changes, views, any transfer (copying), deletion; the employee who did it; the purpose and grounds; recorded automatically; kept for one year from the end of the year of the operation | The log of actions with personal data (§27.6) |
| 3.20 | Facts of violations of processing and protection are documented | The data breaches journal (§27.10) |

## General Data Protection Regulation (EU) 2016/679

| Article | What it asks for | Where in ALDAP |
|---|---|---|
| Art. 5(1)(c), (e) ⁉️ | Data minimisation; storage limitation | Field marks, retention terms |
| Art. 12(3) | An answer within one month of the request, counted to the same day of the next month (EDPB Guidelines 01/2022, example 32) | The term «fulfil» is the earlier of this date and 30 calendar days (§27.4) |
| Art. 13 ⁉️ | What a person is told when the data is collected | The notice (§27.2) |
| Art. 15 | Confirmation of processing, the purposes, the categories, the recipients, the storage period, the rights, the source, a copy in a commonly used electronic form (EDPB Guidelines 01/2022) | The copy of data as one HTML file with «Відомості про обробку» (§27.3) |
| Art. 16, 17, 18, 21 ⁉️ | Rectification, erasure, restriction, objection | Requests; the decision is the administrator's (§27.4) |
| Art. 20 ⁉️ | Portability applies to data provided by the person on consent or contract | Not given: the ground is the legitimate interest (§27.3) |
| Art. 30 ⁉️ | The record of processing: the controller, purposes, categories of people and data, recipients, time limits for erasure, security measures | The register (§27.7) |
| Art. 32 ⁉️ | Security of processing | Store encryption, 2FA of administrators, the log of actions |
| Art. 33 ⁉️ | A breach is reported to the supervisory authority without undue delay and, where feasible, within 72 hours; every breach is documented | The data breaches journal with a 72-hour countdown for cases under the GDPR (§27.10) |

## Choices made in ALDAP and their limits

- **The ground is the legitimate interest; the notice informs, it is not consent.** The
  button records that a person has read a version. A company with another ground records it in
  its own documents.
- **The notice is a required step of the user page.** A person cannot set a password or use
  the user page before reading it. Sign-ins of applications over LDAP are not affected.
- **No «My data» screen.** The law grants access on request. The data is given as a copy after
  an administrator has checked who asks; a taken-over session does not show everything at once.
- **A request on the user page is not the formal request of Art. 16(4).** It asks no identity
  document. A copy is refused only when the administrator cannot confirm who sent the request;
  the person is then pointed to a written request.
- **The grace period (30 days by default).** Nothing is deleted at the moment an account loses
  access: a mistake must be reversible. During the period the account cannot sign in.
- **Anonymisation after 36 months by default.** ⁉️ The term follows the general three-year
  limitation period for civil claims; no rule was found that orders keeping the data, so the
  company sets the term it can justify.
- **The log of actions names the employee for administrators only.** The person sees the date,
  the action and the purpose (Typical procedure item 3.6). ⁉️ Under the GDPR the same reading
  is given in CJEU case C-579/21; the judgment was not read in the official text.
- **The log does not record each LDAP read of an application.** The standing transfer to an
  application is described by its profile, the notice and the register.
- **Backups and external logs.** ALDAP does not clean backup copies of the store, standard
  output, syslog or event files kept outside it. Data lives there until those copies are
  removed; the notice says so.
- **Requests are never automatic.** A request to erase data opens a task for an administrator.
  The law allows keeping data that is still needed, for example for a dispute.

## What the company does outside the application

1. Names the controller and a contact for personal data questions and enters them in the
   settings.
2. Confirms the legal ground of the processing in its own documents.
3. Has a written contract with any contractor who maintains the system.
4. Answers written requests by letter, with the name of the official, the date and the reason
   of a refusal (Art. 17), and marks the request in the panel.
5. Appoints a responsible person or unit where the law requires one (Art. 24(2)), and has a
   procedure for a data breach: who decides, who is told and when. ALDAP helps with the facts:
   events, the log of actions and the data breaches journal show what was touched.
6. Keeps the backup copies of the store and the key halves apart, and deletes old copies by its
   own schedule.
7. Reviews this file when the laws change.
