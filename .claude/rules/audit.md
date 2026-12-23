---
paths:
  - "**/.github/workflows/audit*.{yaml,yml}"
  - "**/.zap/**"
  - "**/docs/audit/**"
---

# Security audit

An audit checks the finished application as a whole. It is separate from development: it is not part of the local run before a push and never runs on a pull request. What `security.md` requires on every change stays required there.

## When and how

- Before the first launch, before a major release, after a stage that changed sign-in, permissions, payments or the processing of personal data or opened something to the outside, after a major upgrade of the framework, a change of deployment (a proxy, single sign-on) or a security incident, when the owner asks, and at least once in 12 months while the product is in use. The yearly audit is a stage in the roadmap, not an automatic run; nothing else runs on a schedule, because new advisories in dependencies are caught by the scheduled vulnerability audit of `security.md`.
- An audit is a stage of its own in the roadmap: a task, a plan, «пиши код», the checks, the report. That «пиши код» covers downloading and running the scanners, the subagents and the report; the audit workflow only where the owner chose GitHub Actions. It does not cover changes to the application.
- The task of the audit states its scope. For the owner's own product it is everything below. For someone else's product that the owner only deploys it is the configuration, the deployment, versions with known vulnerabilities and the dynamic scan; its code is not reviewed and ASVS is not checked in full unless the owner asks.
- After the stage that fixes the findings, a re-audit runs the same plan again, checks that the test of each finding now passes and has a separate agent review the fixes. Only a new report changes the verdict.

## Dynamic scan (ZAP)

- ZAP runs in the audit session: the current release from the official GitHub repository `zaproxy/zaproxy`, its SHA-256 checked against `ZapVersions.xml` in `zaproxy/zap-admin`, started with `zap.sh -cmd -autorun <plan>`; it needs Java 17 or higher, and no Docker. Before the scan `-addonupdate` updates the add-ons: scan rules are released apart from ZAP itself. If the session cannot download or start it, do not move the scan elsewhere on your own: ask the owner, with options (run ZAP in GitHub Actions, change the session's access, leave the scan not done). Only with the owner's decision ZAP runs in GitHub Actions on `ubuntu-latest`, and the report says so. The rules below about `audit.yml` and the official actions apply only then.
- In both cases the target is a temporary copy of the application on `localhost`, with made-up data and test accounts. Never production, a shared environment or anything the owner does not own: the scan sends real attacks and can change data. Mail, webhooks, payments, push and other outbound integrations of the copy are replaced with fakes or switched off, because the active scan triggers them.
- The Automation Framework plan runs the spider, the passive and the active scan; `spiderAjax` as well when pages are built by JavaScript, and an import of the API definition (`openapi`, `graphql`, `soap`, `postman`) when the application has one. The plan lives in `.zap/` of the project; the downloaded ZAP is not committed.
- The scan signs in as a test user, in the simplest way that works for the application:
  - a token in a header signs the user in: the environment variable `ZAP_AUTH_HEADER_VALUE`;
  - a sign-in form with a login and a password: the plan signs in;
  - a second factor, a passkey or a device key: a script in the audit session or job creates a session for the test user by the application's own means and passes it to ZAP. The application code gets no sign-in bypass, switch or special account for this.
- The run fails when the scan reached no pages behind the sign-in: a green scan that reached nothing is not a result. The plan (a `url` test) or a step after it checks addresses that only a signed-in user sees; with `action-full-scan` a step after the scan checks the report and has `if: always()`, because `fail_action: true` fails the scan step on any alert and later steps would be skipped.
- The reached addresses are compared with the application's own list of routes. A route that was not reached is a check that was not done; the report lists the reached and the missed pages and API routes.
- The plan's `exitStatus` job has `errorLevel: High` and `warnLevel: Medium`: without `errorLevel` the run is green on any alerts.
- The spider (`maxDuration`) and the active scan (`maxScanDurationInMins`, `maxRuleDurationInMins`) have time limits in the plan; there are none by default. In the session the whole scan runs as one background command whose limit is above their sum, so ZAP is not killed before the report. A scan stopped by a limit is reported as partial.
- An alert is ignored only in the plan or the rules file, with the reason, and is listed in the report.
- In GitHub Actions: the workflow has its own file, `audit.yml`, started only by `workflow_dispatch`, never by `schedule`, `pull_request` or `push`, and its job has a timeout above the plan's limits. `zaproxy/action-af` runs the same plan; when a token in a header signs the user in, `zaproxy/action-full-scan` with `ZAP_AUTH_HEADER_VALUE` is enough (spider limit: `-m` in `cmd_options`). The action is pinned as `security.md` requires, and the ZAP image by digest in `docker_name`; both are brought up to date at the start of each audit. For `action-full-scan`: `allow_issue_writing: false`, because by default it writes the report into an issue, and `fail_action: true`; `action-af` has no such inputs.

## Images

- For the audit, ordinary base images may be used instead of Docker Hardened Images, and the application may be started from source. Such an image is built inside the audit session or job, never published, deployed or reused for a release.
- An ordinary image has different system packages, so its package vulnerabilities say nothing about production. Those are checked on the production image (`containers.md`).

## Review

- Compliance with OWASP ASVS 5.0.0 level 2: each requirement is met (with the test or the place in the code), not met, or not applicable (with the reason). The first audit, an audit before a major release and an audit after a change of the ASVS version check every requirement; other audits re-check the requirements touched by the changes since the last audited commit and all that were not met. The matrix (number, status, proof) is kept with the reports. Requirements are cited by number (`v5.0.0-8.2.2`); the ASVS text is not copied, because its licence is CC BY-SA 4.0 (`licensing.md`).
- The report also sums up, for the audited commit, what the other rules require: the dependency vulnerability audit, the secret scan over the full history, licences, the scan of the production image and container hardening (`containers.md`), retention terms and a tested restore from a backup (`data.md`). What the session cannot check itself (for example an image built on the owner's host) is listed as not checked, with what the owner has to do.
- The code is reviewed by a separate agent that did not write it and gets the code and these rules, not the author's explanations; on a different model where the session offers one. It looks first at access to other people's data, sign-in and sessions, input validation, outbound requests, secrets and business logic, which scanners miss.
- Besides the security rules of the linter, the audit runs a static analyser where the language has a free one with a compatible licence (`licensing.md`).
- Every finding is confirmed in the code or by a failing test before it is reported; what could not be confirmed is marked so. Such a test is kept with the report, not in the application's repository, until the pull request that fixes the finding.
- An audit by an agent does not replace a penetration test by a person. Before the first launch of an application with payments or personal data, remind the owner to order one; the decision is the owner's.

## Result

- Every finding, whatever found it, has one of five levels, set by its consequence and by who can use it. Critical: an outsider without an account, or any user without special conditions, gets other people's data, access without the right to it, code execution or a bypass of sign-in, or destroys data. High: the same harm, but it needs an account with rights or unusual conditions. Medium: such harm needs another weakness as well. Low: a weaker defence with no direct harm. Informational: a note. ZAP's highest level is High, so the level of its alert is set anew by these definitions and can be raised to Critical.
- A Critical finding is not kept until the end of the audit: tell the owner at once, in one plain line, what is exposed and to whom, and go on with the audit without waiting for an answer. If the same hole is in a version that is already running, say that first.
- The report is in Ukrainian and is written for a reader who skims. The first line is the verdict: «МОЖНА ЗАПУСКАТИ», or «НЕ МОЖНА» with the blockers counted by kind, Critical first (for example «НЕ МОЖНА: 1 критична, 2 високі»). Next, only what blocks the launch, one plain line each, Critical first: open Critical and High findings, ASVS level 2 requirements that are not met, and checks that were not done or were partial. Details come after that.
- A blocker is lifted only by a fix or by the owner's written acceptance of the risk (what, why, until what date), recorded in the report. Medium findings do not block; each is listed with a proposed term for the fix.
- The details: the audited commit, the versions of ZAP and of its add-ons (`-suppinfo`), the hash of the plan, what was checked, what was not and why, and the findings by level, each with the place, the consequence and the proposed fix. No findings is a result to check a second way (`coding.md`).
- The audit does not change the application. Fixes are a separate stage, each with a negative test (`security.md`).
- If the task of the audit does not say where the reports are kept, ask the owner and propose a separate private repository: git history keeps a report forever, and the application's repository may become public later. Never mention or link to that place anywhere in the audited project: not in its documentation, instructions, roadmap, comments, commit messages or pull requests. The project records only that the audit was done, the audited commit and the verdict. Reports, scanner output, logs, the ASVS matrix and the tests that prove findings list working ways to attack the application, so nothing of them is ever public: no public issue, pull request, workflow artifact or log. In GitHub Actions ZAP attaches its report to the workflow run, so there the audit workflow lives in a private repository too.
