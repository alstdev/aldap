# Releases

`.github/workflows/release.yml` builds and publishes a release when a tag `v*` is pushed. The
owner creates the tag; nothing in the repository creates one. The container image is built
and described by an SBOM, but it is not pushed to any registry (`docs/DECISIONS.md`,
«Container image publication»).

## What a release contains

| Artifact | How |
|---|---|
| `aldap_linux_amd64`, `aldap_linux_arm64`, `aldap_windows_amd64.exe`, `aldapctl_*` (same platforms), `aldap-web_linux_amd64`, `aldap-web_linux_arm64` | `make build VERSION=<tag>`: static, `-trimpath`, version/commit/date in `aldap version` |
| `aldap_<tag>_sbom.cdx.json` | CycloneDX SBOM of the Go modules (syft via `anchore/sbom-action`) |
| `sbom-aldap_aldap_<tag>.cdx.json`, `sbom-aldap_aldap-web_<tag>.cdx.json` | CycloneDX SBOM of each container image: the core and the web container (syft in `build.sh`) |
| `SHA256SUMS` | SHA-256 of the binaries and the source SBOM |
| `SHA256SUMS.sigstore.json` | keyless cosign signature bundle of `SHA256SUMS` (GitHub OIDC, Rekor) |
| Release notes | the `## [<version>]` section of `CHANGELOG.md` (`scripts/release-notes.sh`) |

Before anything is published the workflow re-runs `go vet`, `make test` and the Samba bench
(`samba.yml`) on the tagged commit. The GitHub Release is created only when the binaries, the
image build, the tests and the Samba bench all succeeded.

## Version

The project version is the file `VERSION` (`MAJOR.MINOR.PATCH`); `make build`, `build.sh` and
the image label `org.opencontainers.image.version` use `v<VERSION>`. Every pull request that
changes what users get raises it and adds its `## [X.Y.Z]` section on top of `CHANGELOG.md`:
a stage raises the minor version (`0.2.0`, `0.3.0`, …), every further pull request of the same
stage the patch version (`0.2.1`, …). Documentation-only pull requests do not raise it.
`TestVersionInSync` keeps `VERSION` and the newest `CHANGELOG.md` section equal.

## Cutting a release (owner)

1. The commit to release has green CI on `main`; its `VERSION` is the version to tag and its
   `CHANGELOG.md` has the `## [X.Y.Z]` section. A tag that differs from `VERSION` or has no
   section fails the workflow.
2. Make sure the repository secrets `DHI_USERNAME` and `DHI_TOKEN` exist (a Docker account with
   access to `dhi.io`): on a tag the image job **fails** without them — no release without the
   image SBOM.
3. `git tag -s vX.Y.Z && git push origin vX.Y.Z`.

The workflow needs `contents: write` (the GitHub Release) and `id-token: write` (keyless signing)
only in the release job; everything else runs with `contents: read`.

## Dry run

`workflow_dispatch` (Actions → release → Run workflow) and pull requests that change
`release.yml`, `scripts/release-notes.sh`, `build.sh` or `Dockerfile` run the same jobs as a dry
run: version `v<VERSION>-dryrun.<sha>`, notes from the `VERSION` section, binaries, SBOM and checksums built
and verified, the DHI image built but not pushed. Nothing is signed (a keyless signature is
itself a public Rekor entry), pushed or released; the job summary lists the files. Without DHI
secrets the dry run skips the image with a warning. `workflow_dispatch` needs the workflow on the
default branch, so before the first merge the pull-request trigger is the dry run.

## Verifying a release

`<owner>/<repo>` is the GitHub repository the release was published from.

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/<owner>/<repo>/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c SHA256SUMS --ignore-missing
```

## DHI base images

`Dockerfile` and `build.sh` pin `dhi.io/golang:1.26.12-debian13-dev` (the patch release equals
the `go.mod` toolchain) and `dhi.io/static:20250419-debian13`; `TestDHITagsPinned` keeps the two
files and `go.mod` in step. When the toolchain moves, move the golang tag with it (the catalog:
<https://hub.docker.com/hardened-images/catalog/dhi/golang>). Pull requires `docker login dhi.io`.

## Base images

Every image build is pinned by digest. A digest (`sha256:…`) identifies the exact content of an
image; a tag can be moved to other content by the registry, a digest cannot. `build.sh` pulls
each base image by its tag, reads the digest of what it pulled and passes it as a build
argument (`DHI_GOLANG_DIGEST`, `DHI_STATIC_DIGEST`, `GOLANG_DIGEST`), so `FROM` uses
`<image>:<tag>@<digest>` and every stage of one build uses the same image. The pinned
references are written to `dist/base-images.txt` (a release attaches it), and the runtime base
is in the image labels `org.opencontainers.image.base.name` and
`org.opencontainers.image.base.digest`:

```sh
docker image inspect --format '{{json .Config.Labels}}' aldap/aldap:latest
```

A build therefore always starts from the current image of a pinned tag, with its security
fixes, and records exactly which image that was. To rebuild from the same base images, pass the
recorded digests: `DHI_GOLANG_DIGEST=sha256:… DHI_STATIC_DIGEST=sha256:… ./build.sh --dhi`; a
malformed digest or one the registry does not have stops the build before it starts.
