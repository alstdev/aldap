# Licensing

## Default model

- The project licence is MIT, and the owner keeps the right to sell a separate commercial licence. Another licence only when the owner agrees it for a project (`coding.md`).
- Dependencies, vendored or copied code, fonts, icons, images, data and base images use permissive licences only: MIT, BSD, Apache-2.0, ISC, Zlib, PSF, 0BSD and similar. Check the licence of every new item, transitive dependencies included, in its official source (package metadata and the `LICENSE` file); never guess it.
- Not without the owner's decision: GPL, AGPL, LGPL, MPL, EPL, CC BY-SA and other copyleft licences; source-available licences (SSPL, BUSL, RSAL and similar); proprietary code; code without a licence. Build and test tools that are not shipped with the product and not linked into it are allowed; when unsure, ask.
- To sell a commercial licence, the owner must hold the rights to all the code. Code by other people is accepted only with a written agreement that allows relicensing it; the agent does not decide this, it asks the owner.

## Design and changes

- The phase 1 plan names every new dependency with its licence, and the choice between libraries takes the licence into account. If a needed function exists only under a copyleft or source-available licence, it is a question in the plan, before approval, with options (another library, own implementation, a separate tool, dropping the function, changing the project licence), the recommended one first.
- The PR that adds, updates or removes a dependency or vendored code also updates the third-party licence list and the required attributions (licences page or file, Apache `NOTICE` files, CC BY credits). The list is generated from lock files where possible, and CI fails when it does not match the dependencies.
- Every dependency update, Dependabot's included, is checked for a licence change; a changed licence is treated as a new dependency.
- Code from the web (answers, documentation, other repositories) is used only under a compatible licence, with a comment giving the source and the licence; otherwise it is written anew. Stack Overflow content is CC BY-SA, so it is not copied.
- `LICENSE` files and package metadata use SPDX identifiers. These rules are not legal advice: when in doubt, ask the owner.
