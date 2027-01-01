# Personal data: the rules Insigno relies on

A memo for the people who deploy Insigno, not legal advice. It lists the rules that the
personal-data functions of `SPEC.md` §27 follow, and what stays the responsibility of the
company. Insigno gives tools and warnings; it does not know what documents, contracts and legal
grounds a company has.

Insigno gives a person what these rules require and nothing beyond it: what the law grants on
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

⁉️ On 2026-12-22 the edition of Law No. 2297-VI was compared again, by a web search only: the
official site could not be opened from the working environment. The search showed the edition of
14.06.2025 (basis: Law No. 4240-IX) as the one in force and no later amendment. The rules of the EU
on what a site keeps in a browser (below) were not read in the official texts either.

⁉️ On 2026-12-27 these were read through a web search only, for the same reason: Art. 29 of Law
No. 2297-VI; the Procedure of notifying the Commissioner (a part of the order No. 1/02-14) and the
explanations of the Commissioner of what «location» means; EDPB Guidelines 1/2024 on the legitimate
interest, version 2.0. The sections that rest on them are marked, and a company reads the texts before
it relies on them.

## What counts as personal data here

In the `vault` and `standalone` modes Insigno holds data about people: names, user names, e-mail
addresses, phone numbers, positions, units, group membership, custom fields marked «personal
data», SSH public keys, requests, records of acknowledgement, the sign-in history and the
other events about a person, the date of the last use of the account and of each application, the
trusted browsers with the days of sign-ins, and the log of actions with personal data. In `proxy` with a
profile that checks a 2FA code it holds the part of this that such a profile needs. Password hashes, 2FA secrets and NT hashes are secrets about a person: they
never leave the core and are deleted first (`SPEC.md` §27.5).

## Law of Ukraine «On Personal Data Protection» (No. 2297-VI)

| Article | What it asks for | Where in Insigno |
|---|---|---|
| Art. 6(3), 6(8) | Data is relevant, adequate and not excessive for its purpose and is kept no longer than needed | The «personal data» mark of a field, retention terms (§25.5, §27.5) |
| Art. 8(2) | The rights of the person: to know the sources, the location, the purpose and the controller; to know the third parties; access to one's data; an answer within 30 calendar days; to object; a motivated demand to change or destroy the data; to complain to the Commissioner or to a court | «Ваші права» in the notice, requests, the copy of data (§27.2–§27.4) |
| Art. 8(2)(12), 8(2)(13) | The person knows the mechanism of automated processing and is protected from an automated decision with legal consequences | «Automated decisions» in the notice: the locks, what they use and how they are lifted (§47.3) |
| Art. 9 | The Commissioner is notified only of processing that carries a particular risk | «Why the Commissioner is not notified» below |
| Art. 10(3) | Employees use the data only within their duties | Roles, the log of actions with personal data (§21.1, §27.6) |
| Art. 11(1)(6) | The legitimate interest of the controller is a ground of processing | The ground stated in the notice; no consent is asked (§27.2) |
| Art. 12(2) | At collection the person is told about the controller, the composition and content of the data, the rights, the purpose and the recipients | The notice as a required step of the user page (§27.2) |
| Art. 15 | Data is deleted or destroyed when its term ends or the relation with the person ends, unless a law says otherwise | Planned deletion and anonymisation (§27.5) |
| Art. 16(4), 16(5) | A request names the full name, the place of residence and the identity document; it is studied within 10 working days and the person is told whether it will be satisfied; it is satisfied within 30 calendar days | A request on the user page is an additional way to ask; the terms «consider» and «fulfil» (§27.4) |
| Art. 17 | Access is not deferred for the person; a refusal names the official, the date and the reason | The letter that answers a written request, prepared outside Insigno (§27.4) |
| Art. 18 | A refusal can be appealed to the Commissioner or to a court | «Ваші права», the text of a refusal (§27.4) |
| Art. 19 | Access of the person to their data is free of charge | No fee |
| Art. 20(3) | Untrue data is changed at once | The request «Виправити дані»; the administrator corrects the record |
| Art. 21(3) | The person is told within 10 working days about a change, deletion or destruction of their data or a restriction of access to it | «Зміни ваших даних» on the account page (§27.11) |
| Art. 29 ⁉️ | Data goes abroad only to a State that gives adequate protection, or on one of the grounds of part 4 | The place of every recipient; «Data sent abroad» below (§47.5) |
| Art. 24(1), 24(2) | The data is protected from loss and unlawful access; a responsible person or unit where the processing is subject to notification | Encryption of the store, roles, 2FA of administrators; the responsible person is the company's matter |

The law itself has no duty to notify anyone of a data breach and no duty to keep a log; both
the log and the record of breaches come from the Typical procedure.

## Typical procedure of processing personal data

| Item | What it asks for | Where in Insigno |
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

| Article | What it asks for | Where in Insigno |
|---|---|---|
| Art. 6(1)(f) ⁉️ | A legitimate interest is a ground when the processing is necessary for it and the rights of the person do not outweigh it | «The legitimate interest: an assessment» below |
| Art. 5(1)(c), (e) ⁉️ | Data minimisation; storage limitation | Field marks, retention terms |
| Art. 12(3) | An answer within one month of the request, counted to the same day of the next month (EDPB Guidelines 01/2022, example 32) | The term «fulfil» is the earlier of this date and 30 calendar days (§27.4) |
| Art. 13 ⁉️ | What a person is told when the data is collected | The notice (§27.2) |
| Art. 15 | Confirmation of processing, the purposes, the categories, the recipients, the storage period, the rights, the source, a copy in a commonly used electronic form (EDPB Guidelines 01/2022) | The copy of data as one HTML file with «Відомості про обробку» (§27.3) |
| Art. 16, 17, 18, 21 ⁉️ | Rectification, erasure, restriction, objection | Requests; the decision is the administrator's (§27.4) |
| Art. 20 ⁉️ | Portability applies to data provided by the person on consent or contract | Not given: the ground is the legitimate interest (§27.3) |
| Art. 30 ⁉️ | The record of processing: the controller, purposes, categories of people and data, recipients, time limits for erasure, security measures | The register (§27.7) |
| Art. 44–49 ⁉️ | A transfer to a third country has a ground of its own | The place of a recipient and `transfer_basis`; the list of countries follows the law of Ukraine, not the decisions of the European Commission (§47.5) |
| Art. 32 ⁉️ | Security of processing | Store encryption, 2FA of administrators, the logs with their hourly seals (§42.4, §43.6); a deletion holds after a restore from a backup (§42.12) |
| Art. 33 ⁉️ | A breach is reported to the supervisory authority without undue delay and, where feasible, within 72 hours; every breach is documented | The data breaches journal with a 72-hour countdown for cases under the GDPR (§27.10) |

## What a site keeps in a browser: trusted browsers

The user page and the admin panel keep a key in the browser (`SPEC.md` §39). For people in the EU
this falls under the rules on storing information in a person's device, whatever the kind of storage:
a key in IndexedDB counts like a cookie.

| Rule | What it asks for | Where in Insigno |
|---|---|---|
| Directive 2002/58/EC, Art. 5(3) ⁉️ | Storing information in the device of a user, or reading it, needs clear information and consent, unless it is strictly necessary for a service the user has asked for | The session cookie and the key of the session: the sign-in the person asked for. The key of a trusted browser: the two rows below |
| WP29 Opinion 04/2012 (WP 194), security of the user ⁉️ | Storage set to make a requested service more secure, for example to detect abuse of the sign-in, needs no consent within a limited time | The mode `learn`: the record serves only the protection of the sign-in, ends after `idle` without sign-ins and is used for nothing else; the person is told first (§39.10) |
| WP29 Opinion 04/2012 (WP 194), sign-in that lasts ⁉️ | A token that keeps a person signed in between sessions of the browser is not exempt: the person chooses it, for example with a box in the form | The mode `on` (Stage 40): the person adds the browser or confirms it (§39.4, §39.9). In `learn` the key signs nobody in |

⁉️ The rows give the content as secondary sources describe it. A company with people in the EU reads
the official texts, or asks a lawyer, before it relies on them.

In Ukraine the ground is the legitimate interest (Art. 11(1)(6) of Law No. 2297-VI), and the person is
told before anything is recorded (Art. 12(2)).

**A text for the own notice of a company.** Where Insigno publishes the notice, the line is in it. The
people who sign in to the admin panel see it under the sign-in form. A company that describes its
systems in a notice of its own can add (with its own term from `[trusted_browsers] idle`):

- «Для захисту входу система доступу може зберігати у вашому браузері ключ і пам'ятати, з яких
  браузерів і коли ви входите. Невживаний браузер забувається через 90 днів.»
- "To protect sign-ins, the access system may keep a key in your browser and remember which browsers
  you sign in from and when. A browser you do not use is forgotten after 90 days."

## The legitimate interest: an assessment

The ground of the processing is the legitimate interest (Art. 11(1)(6) of the Law; Art. 6(1)(f) of the
GDPR ⁉️). It holds when three things are true: the interest is lawful, real and named; the processing is
necessary for it; the rights of the person do not outweigh it. EDPB Guidelines 1/2024, version 2.0, name
the same three conditions ⁉️. The company makes the assessment, keeps it with its documents and looks at it
again when a term or a setting changes. The table is a draft for it; the last row is for the company to
answer.

| | Sign-in history and events | Locks | The address of a sign-in |
|---|---|---|---|
| Interest | To know who signed in where, to find a stolen password and to answer what happened | To stop somebody who tries passwords, and to close accounts nobody uses | To see an attack from one place, and to tell the person which sign-in is theirs |
| Why it is needed | Without the records a stolen account is found only when harm is done, and nobody can tell what it touched | A password is guessed when the number of attempts has no bound | Many names tried from one address are seen by the address only |
| What is taken | The time, the application, the IP address, the result and the cause of a refusal. No password and nothing of what the person did in the application | The number of wrong attempts and the date of the last use | The IP address and the kind of the browser. No city, no coordinates, no route |
| Least data and time | One term, `privacy.signin_history_days` (365 days: the same year as the log of operations of item 3.11 of the Typical procedure, and the usual term of security logs) | The counters end with the time of the lock; the date of the last use stays with the account | The term of the history |
| What the person expects | A system of accounts at work keeps a record of the sign-ins; the notice says so before the first use | The page and the notice say that wrong attempts close the sign-in for a time | The notice names the address |
| Harm to the person and what limits it | A record could be used to watch when somebody works. Only people with a role in the admin panel see it, every view of a person is in the log of actions with personal data, and the purpose does not cover working hours | A person cannot sign in for a time. An administrator lifts the lock; the notice names the contact for objections | An address may tell the network of a home. It leaves the server only to a recipient with a place |
| For the company | Is the term still needed? Does anybody use the history for another purpose, such as working hours? That needs a ground of its own | Is `vault.policy.inactive_lock_after`, when it is set, long enough for a leave? | Who reads the addresses, and is that needed? |

This version does not look up the country of an address. A company that switches such a check on in a later
version adds a column for it first.

## Own devices of people

- The rules are the same as for a device of the company, and there is no page that asks for consent: consent
  given to an employer is not regarded as free, so it would add nothing.
- Insigno installs nothing on the device and reads nothing from it. It sees what the browser or the
  application sends: the IP address and the kind of the browser. Where trusted browsers are on, the browser
  also keeps a key («What a site keeps in a browser»). The notice says this.
- The address of a device at home is the address of a home. This is one more reason to keep the term of the
  history no longer than needed and not to use it for anything but the protection of sign-ins.
- What a person does in the application, and how the application treats the device, is described by the
  owner of that application, not by the notice of Insigno.

## Why the Commissioner is not notified

⁉️ The Law asks for a notification only of processing that carries a particular risk (Art. 9). The Procedure
of the order No. 1/02-14 lists the kinds of data (item 1.2). Among them are health, sexual life, biometric and
genetic data, administrative and criminal liability, and **the location or the routes of movement of a person**;
the company reads the whole list. By the explanation of the Commissioner, the place of residence or of
registration and business trips are not «location». The site of the Commissioner says that processing in
labour relations is an exception.

Insigno holds none of these:

- no field of the notice is of these kinds, and a company does not add such a field of its own;
- an IP address with the time of a sign-in names a network, not the place where a person was. Insigno does not
  work out a city or coordinates, has no map and no report of movement, and will keep at most the country
  (`SPEC.md` §47.8);
- the fields «city» and «address» of the directory say where a person works or gets mail, and are never
  joined with the sign-ins.

**Three cases that change this.** The company then notifies the Commissioner, within 30 working days from the
start of such processing, or does not do it:

1. an exact place of a sign-in is kept: coordinates, a building, the name of an access point, by Insigno or by
   a system that gets its events;
2. the sign-ins are used to control where a person was, whatever system does it: a report of who was in which
   office is such a use;
3. an exact place is kept of people outside labour relations: contractors, volunteers, clients. The exception
   for labour relations does not cover them.

## Data sent abroad

⁉️ Art. 29 of the Law: data goes to a State that gives adequate protection. The States of the European Economic
Area and the parties to Convention No. 108 of the Council of Europe are regarded as such. For another State part 4
names the grounds: the clear consent of the person; a contract with a third person for the benefit of the
person; the vital interests of the person; the public interest or a legal claim; guarantees of the controller
that the private and family life is not interfered with.

Insigno asks for the place of everyone who gets data of people, and gives nothing to a recipient without one
([privacy.md](privacy.md) «Recipients and countries»):

| Setting | What the company states with it |
|---|---|
| `data_location = "own"` | The recipient works on servers of the company, in its own country |
| `data_location = "DE"` | The recipient keeps the data in this country: a country of the list needs nothing else |
| `data_location` with `transfer_basis` | The country is not in the list; the company has the ground named here, for example a contract with guarantees and its number |
| `[privacy.hosting]` | A company abroad hosts the servers or the backup copies |

- The list is in `internal/country` with its date: the 30 States of the European Economic Area and 24 other parties
  to Convention No. 108. ⁉️ It was put together from a web search, not from the chart of signatures of the
  Council of Europe. A country that joined later is missing and asks for a ground, so the error is on the
  strict side.
- Data never goes to the Russian Federation or the Republic of Belarus, whatever the ground.
- Insigno does not check that the statement is true: it shows the place in the notice and in the register, and
  a change of it in the log of values.
- A service in a country of the list may have a subcontractor elsewhere. The contract with it says where the
  data goes; the place is the farthest one.
- The place of an application says nothing of what the application sends on. That is described by its own owner.

## The contact and the printed notice

- A person must be able to ask about their data without signing in: an account may be locked, and somebody who
  left has none. So the contact of the notice is known outside Insigno too: in the document people sign when
  they are hired, on the internal site or on the board of the office. It is an address or a phone of a role,
  not of one employee, and somebody answers it.
- The notice opens only after the sign-in to the user page. People who have access to an application and cannot
  sign in to the page get it printed: the admin panel prints or saves the version in force in Ukrainian and English
  («Personal data», «Notice»). The admin panel counts these people; that they were told is recorded by
  the company, for example with a signature on the printed page.
- The registered address is required, because the person must know who answers for the data. Where the servers
  stand is neither asked nor published; a company abroad that hosts them is a recipient.
- Whoever has not read the version in force is listed in the admin panel with an export for a mailing. The sign-in to
  applications does not depend on it, so the company reminds people itself.

## Choices made in Insigno and their limits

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
- **Backups and receivers of events.** Insigno does not clean backup copies of the store and what a
  receiver of events (syslog, a webhook, the standard output) keeps. Data lives there until those copies are
  removed; the notice says so. The files of `[events.file]` are deleted by the term of the history where a
  store exists.
- **Requests are never automatic.** A request to erase data opens a task for an administrator.
  The law allows keeping data that is still needed, for example for a dispute.

## What the company does outside the application

1. Names the controller, its registered address and a contact for personal data questions and enters
   them in the settings: no version of the notice is published without them. Tells people the contact
   outside Insigno too.
2. Confirms the legal ground of the processing in its own documents: the assessment above, completed.
3. Has a written contract with any contractor who maintains the system.
4. Answers written requests by letter, with the name of the official, the date and the reason
   of a refusal (Art. 17), and marks the request in the admin panel.
5. Appoints a responsible person or unit where the law requires one (Art. 24(2)), and has a
   procedure for a data breach: who decides, who is told and when. Insigno helps with the facts:
   events, the log of actions and the data breaches journal show what was touched.
6. Keeps the backup copies of the store and the key halves apart, and deletes old copies by its
   own schedule.
7. Reviews this file when the laws change.
