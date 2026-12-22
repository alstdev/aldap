# Writing code

## Environment

- Development happens only in cloud sessions; the owner has no local git or development environment. Never propose steps on the owner's computer (cloning, building, copying files, running tests or scripts): do the work in the session. "Locally" in these instructions means the session's own environment. If the session cannot do something (no access, a platform limit), say what is blocked and what the owner can change in the GitHub or claude.ai settings.
- The files in `.claude/rules/` are shared rules: do not edit them in the project, and do not write anywhere where they came from. A change to them is proposed to the owner.
- Language: code, identifiers, comments, commit messages and logs in English; with the owner in Ukrainian (replies, plans, questions, PR titles and descriptions).
- Git: commits you create have `Claude <noreply@anthropic.com>` as author and committer, never the owner's name or address. Mentioning Claude in commit messages and pull requests is allowed, in code and documentation it is not. Session IDs and session links (`Claude-Session`, links to the page of a session) never appear anywhere: they are personal data. Check this before every push and after creating or editing a pull request; if the platform adds a session link on its own, remove it, and if it comes back, stop and tell the owner.

## Name, copyright and licence

- The project name is agreed with the owner before the first commit: propose 3–5 names, the recommended one first, each with one line on its meaning, and check, not assume, that the name is free where it will be used (GitHub repository, package registry, domain).
- The copyright holder (author) and the licence are agreed with the owner before the first `LICENSE` file, release or image; propose MIT with the owner's right to sell a commercial licence (`licensing.md`). Never invent or assume them, and do not take them from another project.
- Once agreed, all three are the same everywhere: `LICENSE`, package metadata, image labels, the About or licences page, the documentation. Changing any of them, or adding a file under another licence, needs the owner's approval. Third-party code follows `licensing.md`.

## Phase 1: plan, no code

- Read the project instructions, the task and only the parts of the code you need.
- Until the owner writes «пиши код»: no files, branches, commits, package installs, tests, builds, servers or subagents. Web search only to verify a fact needed for a question.
- Before planning any stage except the audit itself, look in the roadmap for a pending audit: an audit stage that is not done while the stage before it is. If there is one, reply only «🛑 СПОЧАТКУ АУДИТ. Запусти етап <номер> або напиши «пропускаю аудит».» and stop. Only that phrase skips it; the skip is written into the roadmap with the date, and the owner is reminded of it before the next release. An urgent fix or a fix of audit findings is not held back.
- Reply with one message and stop:
  1. Plan, 5–10 lines: what changes where and in which module (`architecture.md`), migrations, new settings, every new dependency with its licence (`licensing.md`); for a new screen, the existing screen it follows; for a new screen or flow, how a user could skip it, break it or misread it, and what prevents that (`architecture.md`); 2–5 acceptance criteria, each checked by a test or a concrete action.
  2. Questions, numbered, each with 2–3 options, the recommended one first with one sentence why. Ask about anything that affects behaviour, data, security, the interface or compatibility; do not ask about implementation details. A rule of these instructions that contradicts the task or cannot apply to it is always such a question, never decided silently; the owner's decision goes into the project instructions as an exception with the reason. With no questions, write that there are none and still wait.
  3. For a feature that touches security, access, personal data or other systems, a short threat model: what is protected, who could attack (an outsider, a user, an administrator, a compromised dependency), how, and what stops it.
  4. Risks and what cannot be done.
- Only «пиши код» is approval. "ok", "yes", "go on" and answers to questions are not: update the plan in one short message and wait again.

## Phase 2: implementation

- After approval, work through to the pull request without stopping. Decide small disputed points yourself and list them in the PR section "Decisions". Stop only when the task cannot be done correctly without an answer.
- Minimal diff: only what the task needs. No unrequested refactoring, renaming, reformatting or improvements. No new dependencies without approval. Build new things after the nearest existing example in the code: the same structure, classes, helpers and behaviour. A new pattern only after the owner's approval.
- Nothing irreversible: migrations only add; data and files are not deleted; nothing that was asked for is removed or left out silently.
- Before removing or rewriting code, a check or a setting that looks odd or unneeded, find out why it exists (git history, tests, documentation). If the reason stays unknown, ask the owner. A defect noticed on the way that is outside the task is neither fixed silently nor ignored: list it as a separate item in the PR or ask the owner.
- Plain, readable code over clever code. Optimise only what was measured to be slow, and give the numbers in the PR.
- No stubs, `TODO` or placeholder logic presented as done. What is not done is listed as not done. Test the real user path, not a simplified one. Make it work on every supported platform, not for one browser.
- Blocked by access, network or a secret: skip that part and describe in the PR what the owner has to do.
- Raise the version in the same PR for every change that reaches users (code, interface, image, installer): SemVer, patch for fixes, minor for features, major for incompatible changes. Change it in every place the project keeps it, and add a changelog entry. Documentation-only changes do not raise it.
- Web interfaces (HTML, CSS, JavaScript) follow Modern Web Guidance (`GoogleChrome/modern-web-guidance` on GitHub, Apache-2.0): modern platform features instead of legacy patterns and extra libraries, within the browsers the project supports. Before building or changing a UI feature, read the matching guides in its `skills/modern-web-guidance/guides/` (file reads or a shallow clone; its CLI only with the owner's approval). On conflict, `security.md` and `texts.md` win.

## Report

- At the end, 2–4 lines: version, PR number, CI state, what is not done. "Works" or "passes" only with evidence: the command and its result; list what was not checked. A result that looks unusually good or odd (no scanner findings, all tests green within a second, an empty diff) is checked a second way first.
- A pitfall that cost time goes into the "Lessons" section of the project instructions.
