# Version and manual build

No release and no image is published (SPEC §24.6): Insigno is installed from a source archive of
`main` and built on the server (`docs/install.md`). `.github/workflows/release.yml` runs only by
hand and publishes nothing; it has no trigger on tags, pushes or pull requests.

## Version

The project version is the file `VERSION` (`MAJOR.MINOR.PATCH`); `make build`, `build.sh` and
the image label `org.opencontainers.image.version` use `v<VERSION>`. Every pull request that
changes what users get raises it and adds its `## [X.Y.Z]` section on top of `CHANGELOG.md`:
a stage raises the minor version (`0.2.0`, `0.3.0`, …), every further pull request of the same
stage the patch version (`0.2.1`, …). Documentation-only pull requests do not raise it.
`TestVersionInSync` keeps `VERSION` and the newest `CHANGELOG.md` section equal.

A build without `.git` (a source archive) takes the version from `VERSION` and reports the
commit as `none`: `aldap version` prints `aldap v<VERSION> (commit none, …)`. CI builds the
binaries and the plain images this way (`ci.yml`, jobs `build` and `docker-plain`).

## Manual build

Actions → release → Run workflow (the workflow must be on the default branch). The run builds,
as artifacts of the run only:

| Artifact | How |
|---|---|
| `aldap_linux_amd64`, `aldap_linux_arm64`, `aldap_windows_amd64.exe`, `aldapctl_*` (same platforms), `aldap-web_linux_amd64`, `aldap-web_linux_arm64` | `make build VERSION=v<VERSION>`: static, `-trimpath`, version/commit/date in `aldap version` |
| `aldap_v<VERSION>_sbom.cdx.json` | CycloneDX SBOM of the Go modules (syft via `anchore/sbom-action`) |
| `SHA256SUMS` | SHA-256 of the binaries and the source SBOM, checked in the run |
| `release-notes.md` | the `## [<VERSION>]` section of `CHANGELOG.md` (`scripts/release-notes.sh`) |
| `sbom-aldap_aldap_v<VERSION>.cdx.json`, `sbom-aldap_aldap-web_v<VERSION>.cdx.json`, `base-images.txt` | with the repository secrets `DHI_USERNAME` and `DHI_TOKEN` only: the DHI images are built (`build.sh --dhi`), described by an SBOM and not pushed; without the secrets this job is skipped with a warning |

Nothing is signed, pushed or released, and every job runs with `contents: read`.
`TestReleaseWorkflowManual` keeps the workflow without automatic triggers and without a
publishing step. To check downloaded artifacts: `sha256sum -c SHA256SUMS --ignore-missing`.

## Scan of the images

`build.sh` scans both finished images for known vulnerabilities before it tags them `latest`, pushes or
signs them: always with `--dhi`, with `SCAN=1` for `--plain` (CI does so on every pull request that
builds the images).

```sh
SCAN=1 ./build.sh --plain
```

- The scanner is Grype, run from an image pinned by digest (`tools/grype/Dockerfile`, updated by
  Dependabot). It reads the image from a file and runs without rights, with a read-only root file system
  and without the socket of the engine.
- A vulnerability of level high or critical that has a fixed version stops the build, and so does a scan
  that could not be done. Build again after the update of the module or of the base image.
- The database of vulnerabilities comes from `grype.anchore.io` and is kept in the volume
  `aldap-grype-db`; the server that builds needs that host. Without it `--plain` builds without
  `SCAN=1`, and then the images are not scanned.

## DHI base images

`Dockerfile` and `build.sh` pin `dhi.io/golang:1.26.12-debian13-dev` (the patch release equals
the `go.mod` toolchain) and `dhi.io/static:20250419-debian13`; `TestDHITagsPinned` keeps the two
files and `go.mod` in step. When the toolchain moves, move the golang tag with it (the catalog:
<https://hub.docker.com/hardened-images/catalog/dhi/golang>). Pull requires `docker login dhi.io`.

## Base images

Every image build is pinned by digest. A digest (`sha256:…`) identifies the exact content of an
image; a tag can be moved to other content by the registry, a digest cannot.

- **DHI images** (`--dhi`): `build.sh` pulls each by its tag, reads the digest of what it pulled and
  passes it as a build argument (`DHI_GOLANG_DIGEST`, `DHI_STATIC_DIGEST`), so `FROM` uses
  `<image>:<tag>@<digest>` and every stage of one build uses the same image.
- **Public images** (`golang` of `--plain`, `ubuntu` of the test benches, the scanner): tag and digest
  are in the `FROM` line. Dependabot proposes the next digest every week.

The pinned references are written to `dist/base-images.txt` (an artifact of the manual build), and the runtime base
is in the image labels `org.opencontainers.image.base.name` and
`org.opencontainers.image.base.digest`:

```sh
docker image inspect --format '{{json .Config.Labels}}' aldap/aldap:latest
```

A DHI build therefore always starts from the current image of a pinned tag, with its security
fixes, and records exactly which image that was. To rebuild from the same base images, pass the
recorded digests: `DHI_GOLANG_DIGEST=sha256:… DHI_STATIC_DIGEST=sha256:… ./build.sh --dhi`; a
malformed digest or one the registry does not have stops the build before it starts.
