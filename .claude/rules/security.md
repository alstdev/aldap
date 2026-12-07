# Security of code and checks

Priority when rules conflict: security, then correctness, then speed and CI minutes.

## Tests and checks are never weakened

- Do not delete, skip, mark as expected to fail or loosen a security test without the owner's explicit approval. Security tests cover authentication, sessions and cookies, CSRF, CSP and headers, permissions, rate limits and lockouts, SSRF, secrets in logs, signatures and encryption. List any approved change in a separate PR section.
- A security fix comes with a negative test that fails without the fix.
- Do not make a test pass by hard-coding the expected value, special-casing the test environment or mocking the check under test.
- Saving CI minutes removes duplicate and idle runs only. It never removes security tests, the dependency vulnerability audit, the secret scan, the licence check or the security rules of the linter.

## Linters and scanners

- The security rules of the linter are always on: Ruff `S` (flake8-bandit) for Python, the equivalent for other languages. Fix the code, not the rule: a rule is never disabled for the whole project; a local exception (one file or one line) carries a comment with the reason and is listed in the PR.
- The linter, the formatter and the type checker run locally before every push and in CI on every pull request that changes code.
- The secret scan (for example gitleaks from a pinned image, full history) runs on every pull request, including documentation-only ones.
- The dependency vulnerability audit (for example `pip-audit`, `npm audit`) runs on every scheduled run, even when there are no new commits: new advisories appear without changes in the repository.
- Licences are checked in CI against the allow-list of `licensing.md`.

## Supply chain

- GitHub Actions: every `uses:` is pinned to a full commit SHA from the action's own repository (not a fork), with a `# vX.Y.Z` comment; Dependabot updates both. Workflows start with `permissions: contents: read`, and a job gets more only when it needs it. `actions/checkout` runs with `persist-credentials: false` unless the job pushes.
- Container images are pinned by digest; dependencies are locked with hashes (lock files, `--require-hashes`).
- Versions: the current stable release at build time, pinned only in lock files and digests. Never invent a version, package, flag, option or API; check the official source.
- Scripts that read untrusted data run isolated (`python -I`); downloaded archives go into their own empty directory.

## Code

- No secrets in code, images, build arguments, logs, error messages, compose `environment:` or the repository. Secrets come from files (`/run/secrets/*`, `*_FILE` variables).
- Validate all input. Outbound requests go only to allow-listed hosts, with a timeout; a redirect target is checked against the allow-list again; TLS verification is never turned off.
- Security defaults are strict. A weaker option is never added silently: propose it to the owner first.
- Example data only: domains under `example.org`, IP addresses from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), placeholder names. No real credentials in tests or CI: use fakes and stubs.
- No destructive actions (deleting files or data, force push, history rewrite) without the owner's explicit confirmation.
