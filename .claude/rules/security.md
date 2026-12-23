# Security of code and checks

Priority when rules conflict: security, then correctness, then speed and CI minutes.

## Requirements

- OWASP ASVS 5.0.0 level 2 is the minimum for every project; level 3 where the owner decides, for example for payments or health data. The phase 1 plan names the requirements the change touches by number (`v5.0.0-8.2.2`), and only those; each is proven by a test or by a place in the code, one line each in the PR.
- A chapter that does not apply to the project (for example WebRTC) is recorded once in the project instructions with the reason. An exception from a requirement that applies needs the owner's approval and is listed in the PR. An existing project is not rewritten at once: first a report of the gaps, then separate agreed stages.
- A security audit is a separate stage. Whoever writes the task of a stage that changes sign-in, permissions, payments or the processing of personal data or opens something to the outside adds an audit stage to the roadmap right after it; the same before the first launch and a major release, after a major framework upgrade, a change of deployment or a security incident, and at least once in 12 months while the product is in use. Before planning or running an audit, read `audit.md`: it loads only with audit files.

## Tests and checks are never weakened

- Do not delete, skip, mark as expected to fail or loosen a security test without the owner's explicit approval. Security tests cover authentication, sessions and cookies, CSRF, CSP and headers, permissions, rate limits and lockouts, SSRF, secrets in logs, signatures and encryption. List any approved change in a separate PR section.
- A security fix comes with a negative test that fails without the fix. Do not make a test pass by hard-coding the expected value, special-casing the test environment or mocking the check under test.
- Saving CI minutes removes duplicate and idle runs only. It never removes security tests, the dependency vulnerability audit, the secret scan, the licence check or the security rules of the linter.

## Linters and scanners

- The security rules of the linter are always on: Ruff `S` (flake8-bandit) for Python, the equivalent for other languages. Fix the code, not the rule: a rule is never disabled for the whole project; a local exception (one file or one line) carries a comment with the reason and is listed in the PR.
- The linter, the formatter and the type checker run locally before every push and in CI on every pull request that changes code.
- The secret scan (for example gitleaks from a pinned image, full history) runs on every pull request, including documentation-only ones. The dependency vulnerability audit (for example `pip-audit`, `npm audit`) runs on every scheduled run, even when there are no new commits: new advisories appear without changes in the repository.
- Licences are checked in CI against the allow-list of `licensing.md`.

## Supply chain

- GitHub Actions: every `uses:` is pinned to a full commit SHA from the action's own repository (not a fork), with a `# vX.Y.Z` comment; Dependabot updates both. Workflows start with `permissions: contents: read`, and a job gets more only when it needs it. `actions/checkout` runs with `persist-credentials: false` unless the job pushes.
- Container images are pinned by digest; dependencies are locked with hashes (lock files, `--require-hashes`).
- Versions: the current stable release at build time, pinned only in lock files and digests. Never invent a version, package, flag, option or API; check the official source.
- Scripts that read untrusted data run isolated (`python -I`); downloaded archives go into their own empty directory.

## Code

- No secrets in code, images, build arguments, logs, error messages, compose `environment:` or the repository. Secrets come from files (`/run/secrets/*`, `*_FILE` variables) and are rotated.
- Service accounts get only the rights they need (for example, write access in a directory only to the needed units and attributes); reading and writing use separate accounts where the system allows it. Credentials that can change another system are held by a separate process or container unless the owner decides otherwise: modules of one process share memory, so splitting secrets between them is no isolation.
- Access to other people's data is tested for every route that reads, changes or deletes a record: user A cannot reach a record of user B by changing an identifier, in the interface and in the API.
- Passwords, sessions, tokens and encryption use the framework's own features or widely used, maintained libraries, never a home-made scheme.
- Validate all input. Outbound requests go only to allow-listed hosts, with a timeout; a redirect target is checked against the allow-list again; TLS verification is never turned off.
- Security defaults are strict. A weaker option is never added silently: propose it to the owner first. Protection never rests on keeping the code, addresses, names or design secret: only keys and secrets are secret. Hiding something is at most an extra layer.
- Example data only: domains under `example.org`, IP addresses from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), placeholder names. No real credentials in tests or CI: use fakes and stubs.
- No destructive actions (deleting files or data, force push, history rewrite) without the owner's explicit confirmation.
