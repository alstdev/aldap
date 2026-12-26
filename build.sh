#!/usr/bin/env bash
# Insigno build script.
#   ./build.sh --dhi       build the images from Docker Hardened Images (requires: docker login dhi.io)
#   ./build.sh --plain     build the images from public golang/scratch (local testing only)
#   ./build.sh --linux     static linux binaries (amd64, arm64) into dist/
#   ./build.sh --windows   windows/amd64 binaries into dist/
#   ./build.sh --all       everything above
#   ./build.sh --podman [--dhi|--plain]  build the images with (rootless) podman instead of docker;
#                          --dhi when no image target is given (requires: podman login dhi.io)
# An image target builds two images: the core (IMAGE: aldap, aldapctl) and the
# web container (WEB_IMAGE: aldap-web).
# Every base image is built by digest and written to dist/base-images.txt: the
# --dhi images are pulled by tag, and the digest of the pulled tag is passed as
# a build argument; the digest of the golang image of --plain is in Dockerfile.
# The --dhi images are scanned for known vulnerabilities (Grype, pinned in
# tools/grype/Dockerfile) before they are tagged latest, pushed or signed: a
# critical or high finding with an available fix stops the build.
# Env overrides: DHI_GOLANG_TAG, DHI_STATIC_TAG, DHI_GOLANG_DIGEST, DHI_STATIC_DIGEST
#   (sha256:<64 hex>, used instead of the resolved digest), IMAGE, WEB_IMAGE, VERSION, NO_SIGN=1, PUSH=1,
#   COSIGN_KEY (key-based signature) or COSIGN_KEYLESS=1 (Sigstore OIDC, CI), both after PUSH=1,
#   SCAN=1 (scan the --plain images too; the --dhi images are always scanned),
#   ATTEST=1 (BuildKit provenance/SBOM attestations; needs a docker-container
#   builder or the containerd image store, so it is off by default; docker only)
set -euo pipefail

IMAGE="${IMAGE:-aldap/aldap}"
WEB_IMAGE="${WEB_IMAGE:-aldap/aldap-web}"
# The project version is the VERSION file (docs/release.md «Version»).
VERSION="${VERSION:-v$(tr -d '[:space:]' < VERSION)}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo none)"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# DHI tags, pinned (docs/DECISIONS.md 2026-10-26 «DHI tags»): the golang patch release is
# the go.mod toolchain; keep both in step with the Dockerfile ARGs (TestDHITagsPinned).
# Catalog: https://hub.docker.com/hardened-images/catalog/ (golang, static)
DHI_GOLANG_TAG="${DHI_GOLANG_TAG:-1.26.12-debian13-dev}"
DHI_STATIC_TAG="${DHI_STATIC_TAG:-20250419-debian13}"

usage() { sed -n '2,/^set -/{/^#/p}' "$0"; exit 1; }

log() { printf '\033[1;34m[build]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[build] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing tool: $1"; }

build_bins() {
  local os="$1"; shift
  need go
  mkdir -p dist
  for arch in "$@"; do
    local ext=""; [ "$os" = "windows" ] && ext=".exe"
    log "go build ${os}/${arch}"
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o "dist/aldap_${os}_${arch}${ext}" ./cmd/aldap
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o "dist/aldapctl_${os}_${arch}${ext}" ./cmd/aldapctl
  done
}

sbom() {
  local target="$1"
  if command -v syft >/dev/null 2>&1; then
    log "SBOM (CycloneDX) for ${target}"
    local src="$target"
    # syft reads the docker daemon by default; podman images need the source prefix.
    [ "$ENGINE" = "podman" ] && src="podman:${target}"
    mkdir -p dist
    syft "$src" -o cyclonedx-json > "dist/sbom-$(echo "$target" | tr '/:' '__').cdx.json"
  else
    log "syft not found, SBOM skipped"
  fi
}

# scanner_ref prints the scanner image, by digest; build.sh runs no other.
scanner_ref() {
  sed -n 's/^FROM \(ghcr\.io\/anchore\/grype:[^ ]*@sha256:[0-9a-f]\{64\}\)$/\1/p' tools/grype/Dockerfile 2>/dev/null
}

# scan stops the build on a critical or high vulnerability of the image that
# has a fix, and when the scan itself fails (no scanner, no database). The
# image is passed as an archive, so the scanner needs no engine socket. The
# database of vulnerabilities is kept in a volume; Grype refuses an old one.
scan() {
  local target="$1" ref dir rc=0
  ref="$(scanner_ref)"
  [ -n "$ref" ] || die "no scanner pinned by digest in tools/grype/Dockerfile"
  dir="$(mktemp -d)"
  log "scan ${target} (${ref})"
  "$ENGINE" save -o "${dir}/image.tar" "$target" || rc=$?
  if [ "$rc" = "0" ]; then
    # Readable for root of the container, which has no capabilities; the image
    # holds no secrets.
    chmod 0755 "$dir" && chmod 0644 "${dir}/image.tar"
    "$ENGINE" run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
      -v "${dir}/image.tar:/image.tar:ro,Z" -v aldap-grype-db:/cache -e GRYPE_DB_CACHE_DIR=/cache \
      -e GRYPE_CHECK_FOR_APP_UPDATE=false \
      "$ref" docker-archive:/image.tar --only-fixed --fail-on high || rc=$?
  fi
  rm -rf "$dir"
  case "$rc" in
    0) ;;
    2) die "${target}: a critical or high vulnerability with an available fix. The image is not tagged latest, pushed or signed: update the base image or the dependency and build again" ;;
    *) die "${target}: the scan did not finish (exit ${rc}). The image is not tagged latest, pushed or signed" ;;
  esac
}

# sign signs the pushed image by digest (a tag can move; a local image has no
# registry signature to attach to).
sign() {
  local target="$1"
  if [ "${NO_SIGN:-0}" = "1" ] || ! command -v cosign >/dev/null 2>&1; then
    log "signing skipped (NO_SIGN=1 or no cosign)"
    return
  fi
  local ref
  ref="$("$ENGINE" image inspect --format '{{index .RepoDigests 0}}' "$target" 2>/dev/null || true)"
  [ -n "$ref" ] || die "no registry digest for ${target}: signing needs PUSH=1"
  if [ -n "${COSIGN_KEY:-}" ]; then
    log "cosign sign --key ${ref}"
    cosign sign --key "$COSIGN_KEY" --yes "$ref"
  elif [ "${COSIGN_KEYLESS:-0}" = "1" ]; then
    log "cosign sign (keyless) ${ref}"
    cosign sign --yes "$ref"
  else
    log "signing skipped (neither COSIGN_KEY nor COSIGN_KEYLESS=1)"
  fi
}

# ENGINE builds the images: docker, or podman with --podman.
ENGINE=docker

DIGEST_RE='^sha256:[0-9a-f]{64}$'

# base_digest IMAGE:TAG [DIGEST] pulls the base image and prints the digest the
# build pins it to: DIGEST when given (pulled by that digest, so a wrong one
# fails), otherwise the digest of what the tag points to now. The pinned
# reference is appended to dist/base-images.txt; messages go to stderr.
base_digest() {
  local ref="$1" want="${2:-}" repo="${1%:*}" got
  if [ -n "$want" ]; then
    [[ "$want" =~ $DIGEST_RE ]] || { printf 'digest for %s is not sha256:<64 hex>\n' "$ref" >&2; return 1; }
    "$ENGINE" pull "${ref}@${want}" >/dev/null 2>&1 || return 1
    got="$want"
  else
    "$ENGINE" pull "$ref" >/dev/null 2>&1 || return 1
    if [ "$ENGINE" = "podman" ]; then
      got="$(podman image inspect --format '{{.Digest}}' "$ref")"
    else
      got="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" |
        sed -n "s#^${repo}@\\(sha256:[0-9a-f]*\\)\$#\\1#p" | head -n 1)"
    fi
  fi
  [[ "$got" =~ $DIGEST_RE ]] || { printf 'no registry digest for %s\n' "$ref" >&2; return 1; }
  log "base image ${ref}@${got}" >&2
  printf '%s@%s\n' "$ref" "$got" >> dist/base-images.txt
  printf '%s\n' "$got"
}

# plain_base prints the golang image of the --plain build, tag and digest, as
# its FROM line in Dockerfile has it.
plain_base() {
  sed -n 's/^FROM \(golang:[^ @]*@sha256:[0-9a-f]\{64\}\) AS build-plain$/\1/p' Dockerfile
}

docker_build() {
  local target="$1"
  need "$ENGINE"
  [ "$IMAGE" != "$WEB_IMAGE" ] || die "IMAGE and WEB_IMAGE name the same image"
  local golang="" dhi_golang_digest="" dhi_static_digest=""
  mkdir -p dist
  : > dist/base-images.txt
  if [ "$target" = "dhi" ]; then
    dhi_golang_digest="$(base_digest "dhi.io/golang:${DHI_GOLANG_TAG}" "${DHI_GOLANG_DIGEST:-}")" ||
      die "cannot pull dhi.io/golang:${DHI_GOLANG_TAG}. Run '${ENGINE} login dhi.io' and/or set DHI_GOLANG_TAG to a tag listed at https://hub.docker.com/hardened-images/catalog/"
    dhi_static_digest="$(base_digest "dhi.io/static:${DHI_STATIC_TAG}" "${DHI_STATIC_DIGEST:-}")" ||
      die "cannot pull dhi.io/static:${DHI_STATIC_TAG}. Set DHI_STATIC_TAG to a tag listed in the DHI catalog"
  else
    golang="$(plain_base)"
    [ -n "$golang" ] || die "no golang image pinned by digest in Dockerfile"
    base_digest "${golang%@*}" "${golang#*@}" >/dev/null || die "cannot pull ${golang}"
  fi
  local extra=()
  if [ "$ENGINE" = "podman" ]; then
    # podman builds OCI images by default, and the OCI format has no
    # HEALTHCHECK: buildah drops it with a warning. The docker format keeps it.
    extra=(--format docker)
    [ "${ATTEST:-0}" = "1" ] && log "ATTEST=1 ignored: BuildKit attestations are docker-only"
  elif [ "${ATTEST:-0}" = "1" ]; then
    extra=(--provenance=true --sbom=true)
  fi
  # The core image first, then the web container from the same build stage.
  local name stage tag
  for name in "$IMAGE" "$WEB_IMAGE"; do
    stage="$target"
    [ "$name" = "$WEB_IMAGE" ] && stage="${target}-web"
    tag="${name}:${VERSION}"
    [ "$target" = "plain" ] && tag="${tag}-plain"
    log "${ENGINE} build target=${stage} tag=${tag}"
    "$ENGINE" build \
      --target "$stage" \
      --build-arg "DHI_GOLANG_TAG=${DHI_GOLANG_TAG}" \
      --build-arg "DHI_STATIC_TAG=${DHI_STATIC_TAG}" \
      --build-arg "DHI_GOLANG_DIGEST=${dhi_golang_digest}" \
      --build-arg "DHI_STATIC_DIGEST=${dhi_static_digest}" \
      --build-arg "VERSION=${VERSION}" \
      --build-arg "COMMIT=${COMMIT}" \
      --build-arg "DATE=${DATE}" \
      "${extra[@]}" \
      -t "$tag" .
    if [ "$target" = "dhi" ] || [ "${SCAN:-0}" = "1" ]; then
      scan "$tag"
    else
      log "not scanned (test images; SCAN=1 scans them)"
    fi
  done
  # Only after both images passed the scan.
  for name in "$IMAGE" "$WEB_IMAGE"; do
    tag="${name}:${VERSION}"
    [ "$target" = "plain" ] && tag="${tag}-plain"
    if [ "$target" = "dhi" ]; then
      "$ENGINE" tag "$tag" "${name}:latest"
    fi
    sbom "$tag"
    if [ "${PUSH:-0}" = "1" ]; then
      log "${ENGINE} push ${tag}"
      "$ENGINE" push "$tag"
      if [ "$target" = "dhi" ]; then
        "$ENGINE" push "${name}:latest"
      fi
      sign "$tag"
    else
      log "not pushed (PUSH=1 pushes and signs)"
    fi
  done
}

[ $# -eq 0 ] && usage
# --podman switches the engine for every image target; given alone it builds --dhi.
images=0
for arg in "$@"; do
  case "$arg" in
    --podman) ENGINE=podman ;;
    --dhi|--plain|--all) images=1 ;;
  esac
done
if [ "$ENGINE" = "podman" ] && [ "$images" = "0" ] && [ "$#" -eq 1 ]; then
  set -- "$@" --dhi
fi
for arg in "$@"; do
  case "$arg" in
    --podman)  ;;
    --dhi)     docker_build dhi ;;
    --plain)   docker_build plain ;;
    --linux)   build_bins linux amd64 arm64 ;;
    --windows) build_bins windows amd64 ;;
    --all)     build_bins linux amd64 arm64; build_bins windows amd64; docker_build plain; docker_build dhi ;;
    -h|--help) usage ;;
    *) die "unknown option: $arg" ;;
  esac
done
log "done"
