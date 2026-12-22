---
paths:
  - "**/.github/workflows/audit*.{yaml,yml}"
  - "**/.zap/**"
  - "**/docs/audit/**"
---

# Security audit

An audit checks the finished application as a whole. It is separate from development: it is not part of the local run before a push and never runs on a pull request. What `security.md` requires on every change stays required there.

## When and how

- Before the first launch, before a major release, after a stage that changed sign-in, permissions, payments or the processing of personal data or opened something to the outside, and when the owner asks. Not on a schedule: without code changes a repeated audit shows almost nothing new, and new advisories in dependencies are caught by the scheduled vulnerability audit of `security.md`.
- An audit is a stage of its own in the roadmap: a task, a plan, «пиши код», the checks, the report. That «пиши код» covers downloading and running the scanners, the subagents and the report; the audit workflow only where the owner chose GitHub Actions. It does not cover changes to the application.

## Dynamic scan (ZAP)

- ZAP runs in the audit session: the current release from the official GitHub repository `zaproxy/zaproxy`, its SHA-256 checked against `ZapVersions.xml` in `zaproxy/zap-admin`, started with `zap.sh -cmd -autorun <plan>`; it needs Java 17 or higher, and no Docker. If the session cannot download or start it, do not move the scan elsewhere on your own: ask the owner, with options (run ZAP in GitHub Actions, change the session's access, leave the scan not done). Only with the owner's decision ZAP runs in GitHub Actions on `ubuntu-latest`, and the report says so. The rules below about `audit.yml` and the official actions apply only then.
- In both cases the target is a temporary copy of the application on `localhost`, with made-up data and test accounts. Never production, a shared environment or anything the owner does not own: the scan sends real attacks and can change data.
- The Automation Framework plan runs the spider, the passive and the active scan. It lives in `.zap/` of the project; the downloaded ZAP is not committed.
- The scan signs in as a test user, in the simplest way that works for the application:
  - a token in a header signs the user in: the environment variable `ZAP_AUTH_HEADER_VALUE`;
  - a sign-in form with a login and a password: the plan signs in;
  - a second factor, a passkey or a device key: a script in the audit session or job creates a session for the test user by the application's own means and passes it to ZAP. The application code gets no sign-in bypass, switch or special account for this.
- The run fails when the scan reached no pages behind the sign-in: a green scan that reached nothing is not a result. The plan checks this with a test for addresses that only a signed-in user sees; with `action-full-scan` a step after the scan checks the report and has `if: always()`, because `fail_action: true` fails the scan step on any alert and later steps would be skipped. The report lists the pages and API routes that were reached and those that were not.
- The plan's `exitStatus` job fails the run on alerts. The spider has a time limit in the plan (there is none by default), and in the session the whole scan runs as one background command with a time limit, so it is not cut off before the report.
- An alert is ignored only in the plan or the rules file, with the reason, and is listed in the report.
- In GitHub Actions: the workflow has its own file, `audit.yml`, started only by `workflow_dispatch`, never by `schedule`, `pull_request` or `push`, and its job has a timeout above the spider's limit. `zaproxy/action-af` runs the same plan; when a token in a header signs the user in, `zaproxy/action-full-scan` with `ZAP_AUTH_HEADER_VALUE` is enough (spider limit: `-m` in `cmd_options`). The action is pinned as `security.md` requires, and the ZAP image by digest in `docker_name`; both are brought up to date at the start of each audit. For `action-full-scan`: `allow_issue_writing: false`, because by default it writes the report into an issue, and `fail_action: true`; `action-af` has no such inputs.

## Images

- For the audit, ordinary base images may be used instead of Docker Hardened Images, and the application may be started from source. Such an image is built inside the audit session or job, never published, deployed or reused for a release.
- An ordinary image has different system packages, so its package vulnerabilities say nothing about production. Those are checked on the production image (`containers.md`).

## Review

- Compliance with OWASP ASVS 5.0.0 level 2 is checked in full: each requirement is met (with the test or the place in the code), not met, or not applicable (with the reason). Requirements are cited by number (`v5.0.0-8.2.2`); the ASVS text is not copied into the project, because its licence is CC BY-SA 4.0 (`licensing.md`).
- The code is reviewed by a separate agent that did not write it and gets the code and these rules, not the author's explanations. It looks first at access to other people's data, sign-in and sessions, input validation, outbound requests, secrets and business logic, which scanners miss.
- Every finding is confirmed in the code or by a failing test before it is reported; what could not be confirmed is marked so. Such a test stays outside the main branch until the pull request that fixes the finding.
- An audit by an agent does not replace a penetration test by a person. Before the first launch of an application with payments or personal data, remind the owner to order one; the decision is the owner's.

## Result

- The report is in Ukrainian and is written for a reader who skims. The first line is the verdict: «МОЖНА ЗАПУСКАТИ», or «НЕ МОЖНА» with the number of blocking findings. Next, only what blocks the launch, one plain line each: open critical and high findings and checks that were not done. Details come after that.
- The details: the audited commit, what was checked, what was not and why, and the findings by severity, each with the place, the consequence and the proposed fix. No findings is a result to check a second way (`coding.md`).
- The audit does not change the application. Fixes are a separate stage, each with a negative test (`security.md`).
- The report lives in `docs/audit/` of a private repository. Reports, scanner output and logs list working ways to attack the application, so nothing of them is ever public: no public issue, pull request, workflow artifact or log. For a public repository the plan and the reports live in a separate private repository; if there is none, ask the owner before the first run. In GitHub Actions ZAP attaches its report to the workflow run, so there the audit workflow lives in that private repository too.
