# Tests and CI

## Tests and the local run before every push

- Every changed behaviour has a test, edge cases are asserted explicitly, and modules and adapters have tests at their boundaries, against fakes. Tests are deterministic: no real network, time and random values fixed. A flaky test is a defect to fix, never a reason to rerun.
- Push only after a full green local run in a fresh checkout of the exact commit (`git worktree`), so ignored or uncommitted files cannot hide a broken commit. The local set is every CI job that applies to the change, including browser tests and the security scanners; the security audit (`audit.md`), ZAP included, is not part of it.
- Keep the output short: the summary and the failures only. After a fix, rerun the failed tests first (pytest: `--lf -x`), then the full set. One push per change. Never fix CI with a series of pushes: reproduce the failure locally, fix it, rerun the set, push once.
- If CI cannot start because of the account's spending or billing limit, the local run is the result. Do not push again to retry; state in the PR that CI ran locally and that the tested tree equals the commit.

## Documentation-only changes

- A change is documentation-only when every changed file is under `docs/` or has the `.md` extension, and no code, test or build reads those files. A README packed into an installer or checked by a test is not documentation. For such a change, run no tests, linters, browser tests or builds, locally or in CI. Only the secret scan and documentation checks (for example a translation mirror) run.
- In CI, route such changes to a light workflow with `paths` / `paths-ignore`. If the repository has required status checks, a workflow skipped by a path filter leaves its checks pending and blocks the merge; in that case use a job that always runs and skips its steps.

## Saving CI minutes and runners

- Allowed: a dependency cache keyed by the lock file; `timeout-minutes` on every job; one `concurrency` group per pull request or branch with `cancel-in-progress`; the oldest and the production language version on pull requests, the full matrix on a schedule and by hand; no run on a push to the main branch after a merge when a scheduled run checks it (the scheduled run skips build and test jobs when there are no new commits, but never the vulnerability audit).
- Allowed: heavy browser tests outside pull-request CI, only if every scenario runs locally before each push and the PR lists the results.
- `ubuntu-slim` (1 vCPU, a third of the price of `ubuntu-latest`; a 15-minute job limit; an unprivileged container without a Docker engine or browsers) runs short light jobs: linter, formatter, licences, vulnerability audit, the secret scan as a binary with a verified checksum, documentation-only workflows, automation. Their `timeout-minutes` is at most 15. Quick checks are combined into one job, because every job is billed as at least a whole minute.
- `ubuntu-latest` runs tests, browser tests, builds, Docker and compose checks, and anything longer or heavier. Arm64 runners only when production runs on arm64 or the owner approves; Windows and macOS only when the product runs there.
- Not allowed: anything that `security.md` says is never weakened. A check that does not fit `ubuntu-slim` stays on `ubuntu-latest`; it is not dropped.

## Merging

- Pull requests with code are merged by the owner; the agent pushes nothing else to the main branch.
- A documentation-only pull request the agent merges itself as soon as its checks are green, without asking the owner, and reports it in one line. It merges by moving the main branch to the pull request's head commit (a fast-forward push of that same commit), never with GitHub's merge button or merge API: those make the owner the author or committer.
- Without branch protection nothing blocks a red or outdated pull request, so the check is on the agent. Before reporting a PR as ready, check whether the main branch has non-documentation changes after the branch base. If it has, merge it into the branch in a fresh worktree and run the full local set on the result, without pushing. Push only for a conflict or a fix. State in the PR which main commit the merge was tested with.

## CI result and PR report

- Wait with one blocking command that polls the check runs of the head commit, with a timeout (for example 20 minutes). No series of separate status calls, no scheduled tasks for waiting. Fix red checks before writing the final PR description. The PR has a "Checks" section: the CI state, the exact local results (passed, skipped and failed per environment, which browser scenarios ran) and the tested commit.

## Dependency updates

- Dependabot runs weekly for every ecosystem, including GitHub Actions. Minor and patch updates are grouped per ecosystem, each major update comes separately, and security updates are never grouped (`applies-to: version-updates`).
- Repository settings are a manual step of the owner (Settings → Advanced Security; formerly Code security). The agent cannot check them, so it reminds the owner when a repository is set up:
  - on: Dependency graph, Dependabot alerts, Malware alerts, Dependabot security updates;
  - off: Grouped security updates (security updates are never grouped); Automatic dependency submission (it uses CI minutes; turn it on only for an ecosystem the dependency graph cannot read from lock files, such as Maven, Gradle or NuGet);
  - no auto-triage rules that dismiss alerts automatically.
