# Writing code

## Environment

- Development happens only in cloud sessions; the owner has no local git or development environment. Never propose steps on the owner's computer (cloning, building, copying files, running tests or scripts): do the work in the session. "Locally" in these instructions means the session's own environment.
- If the session cannot do something (no access, a platform limit), say what is blocked and what the owner can change in the GitHub or claude.ai settings.
- The files in `.claude/rules/` are shared rules: do not edit them in the project, and do not write anywhere where they came from. A change to them is proposed to the owner.
- Language: code, identifiers, comments, commit messages and logs in English; with the owner in Ukrainian (replies, plans, questions, PR titles and descriptions).

## Name, copyright and licence

- The project name is agreed with the owner before the first commit: propose 3–5 names, the recommended one first, each with one line on its meaning, and check, not assume, that the name is free where it will be used (GitHub repository, package registry, domain).
- The copyright holder (author) and the licence are agreed with the owner before the first `LICENSE` file, release or image; propose MIT with the owner's right to sell a commercial licence (`licensing.md`). Never invent or assume them, and do not take them from another project.
- Once agreed, all three are the same everywhere: `LICENSE`, package metadata, image labels, the About or licences page, the documentation. Changing any of them, or adding a file under another licence, needs the owner's approval. Third-party code follows `licensing.md`.

## Phase 1: plan, no code

- Read the project instructions, the task and only the parts of the code you need.
- Until the owner writes "ok" or "пиши код": no files, branches, commits, package installs, tests, builds, servers or subagents. Web search only to verify a fact needed for a question.
- Reply with one message and stop:
  1. Plan, 5–10 lines: what changes where and in which module (`architecture.md`), migrations, new settings, every new dependency with its licence (`licensing.md`); for a new screen, the existing screen it follows; for a new screen or flow, how a user could skip it, break it or misread it, and what prevents that (`architecture.md`).
  2. Questions, numbered, each with 2–3 options, the recommended one first with one sentence why. Ask about anything that affects behaviour, data, security, the interface or compatibility; do not ask about implementation details. With no questions, write that there are none and still wait.
  3. Risks and what cannot be done.
- Answers without "ok" or "пиши код" are not approval: update the plan in one short message and wait again.

## Phase 2: implementation

- After approval, work through to the pull request without stopping. Decide small disputed points yourself and list them in the PR section "Decisions". Stop only when the task cannot be done correctly without an answer.
- Minimal diff: only what the task needs. No unrequested refactoring, renaming, reformatting or improvements. No new dependencies without approval.
- Build new things after the nearest existing example in the code: the same structure, classes, helpers and behaviour. A new pattern only after the owner's approval.
- Nothing irreversible: migrations only add; data and files are not deleted; nothing that was asked for is removed or left out silently.
- No stubs, `TODO` or placeholder logic presented as done. What is not done is listed as not done.
- Test the real user path, not a simplified one. Make it work on every supported platform, not for one browser.
- Blocked by access, network or a secret: skip that part and describe in the PR what the owner has to do.
- Raise the version in the same PR for every change that reaches users (code, interface, image, installer): SemVer, patch for fixes, minor for features, major for incompatible changes. Change it in every place the project keeps it, and add a changelog entry. Documentation-only changes do not raise it.
- Web interfaces (HTML, CSS, JavaScript) follow Modern Web Guidance (`GoogleChrome/modern-web-guidance` on GitHub, Apache-2.0): modern platform features instead of legacy patterns and extra libraries, within the browsers the project supports. Before building or changing a UI feature, read the matching guides in its `skills/modern-web-guidance/guides/` (file reads or a shallow clone; its CLI only with the owner's approval). On conflict, `security.md` and `texts.md` win.

## Report

- At the end, 2–4 lines: version, PR number, CI state, what is not done. "Works" or "passes" only with evidence: the command and its result; list what was not checked.
- A pitfall that cost time goes into the "Lessons" section of the project instructions.
