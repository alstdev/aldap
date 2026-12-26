# syntax=docker/dockerfile:1.7
# Insigno containers. Two images, each with two runtime targets:
#   dhi,   dhi-web   — Docker Hardened Images (production):  docker build --target dhi .
#   plain, plain-web — public golang + scratch (local tests): docker build --target plain .
# dhi and plain hold the core (aldap, aldapctl); dhi-web and plain-web hold the
# web container (aldap-web: administrator panel, user page) and nothing of the core.
# Verify DHI tags in https://hub.docker.com/hardened-images/catalog/ ; `docker login dhi.io` is required.

# Pinned (docs/DECISIONS.md «DHI tags»), same defaults as build.sh (TestDHITagsPinned).
ARG DHI_GOLANG_TAG=1.26.12-debian13-dev
ARG DHI_STATIC_TAG=20250419-debian13
# Digests of the DHI images (sha256:<64 hex>). build.sh resolves the digest of
# each tag it pulls and passes it here, so the build uses exactly that image
# (docs/release.md «Base images»); empty = the tag alone. The public golang
# image has its digest in its FROM line, where Dependabot updates it.
ARG DHI_GOLANG_DIGEST=
ARG DHI_STATIC_DIGEST=

# ---------- build stage: DHI ----------
FROM dhi.io/golang:${DHI_GOLANG_TAG}${DHI_GOLANG_DIGEST:+@${DHI_GOLANG_DIGEST}} AS build-dhi
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -buildvcs=false -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/aldap ./cmd/aldap && \
    go build -buildvcs=false -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/aldapctl ./cmd/aldapctl && \
    go build -buildvcs=false -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/aldap-web ./cmd/aldap-web && \
    mkdir -p /out/empty && \
    mkdir -p -m 0700 /out/state/var/lib/aldap /out/state/var/lib/aldap-seals /out/state/var/backups/aldap /out/state/run/aldap

# ---------- build stage: plain ----------
FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build-plain
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -buildvcs=false -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/aldap ./cmd/aldap && \
    go build -buildvcs=false -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/aldapctl ./cmd/aldapctl && \
    go build -buildvcs=false -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/aldap-web ./cmd/aldap-web && \
    mkdir -p /out/empty && \
    mkdir -p -m 0700 /out/state/var/lib/aldap /out/state/var/lib/aldap-seals /out/state/var/backups/aldap /out/state/run/aldap

# ---------- runtime: DHI static ----------
FROM dhi.io/static:${DHI_STATIC_TAG}${DHI_STATIC_DIGEST:+@${DHI_STATIC_DIGEST}} AS dhi
ARG DHI_STATIC_TAG
ARG DHI_STATIC_DIGEST
ARG VERSION=dev
LABEL org.opencontainers.image.title="Insigno" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="dhi.io/static:${DHI_STATIC_TAG}" \
      org.opencontainers.image.base.digest="${DHI_STATIC_DIGEST}" \
      org.opencontainers.image.description="LDAP proxy with virtual directory, brute-force protection and IDS telemetry" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build-dhi --chown=65532:65532 /out/aldap /usr/local/bin/aldap
COPY --from=build-dhi --chown=65532:65532 /out/aldapctl /usr/local/bin/aldapctl
# State, socket and backup directories owned by the image user, mode 0700:
# a new named volume takes them over, owner and mode (without this a
# scratch-like image gives root:root and the CA cannot be created). Parents
# stay root-owned. They are copied as entries of their parents: podman
# build creates a copied directory itself with mode 0755 and ignores
# --chmod on it, but keeps the mode of the entries inside. /var/backups/aldap
# is the [store.backup] dir and /var/lib/aldap-seals the [privacy] seal_dir
# of the examples; neither is a VOLUME, since without scheduled copies and
# seals nothing is mounted there.
COPY --from=build-dhi /out/empty /var/lib
COPY --from=build-dhi /out/empty /var/backups
COPY --from=build-dhi /out/empty /run
COPY --from=build-dhi --chown=65532:65532 /out/state/var/lib/ /var/lib/
COPY --from=build-dhi --chown=65532:65532 /out/state/var/backups/ /var/backups/
COPY --from=build-dhi --chown=65532:65532 /out/state/run/ /run/
USER 65532:65532
VOLUME ["/etc/aldap", "/var/lib/aldap", "/run/aldap"]
ENV ALDAP_CONFIG=/etc/aldap/aldap.toml
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/aldap", "check", "--quick"]
ENTRYPOINT ["/usr/local/bin/aldap"]
CMD ["run"]

# ---------- runtime: DHI static, web container ----------
# No volume, no state directory and no default command: the role (admin or
# portal) is named by whoever starts the container.
FROM dhi.io/static:${DHI_STATIC_TAG}${DHI_STATIC_DIGEST:+@${DHI_STATIC_DIGEST}} AS dhi-web
ARG DHI_STATIC_TAG
ARG DHI_STATIC_DIGEST
ARG VERSION=dev
LABEL org.opencontainers.image.title="Insigno web" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="dhi.io/static:${DHI_STATIC_TAG}" \
      org.opencontainers.image.base.digest="${DHI_STATIC_DIGEST}" \
      org.opencontainers.image.description="Administrator panel and user page of Insigno" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build-dhi --chown=65532:65532 /out/aldap-web /usr/local/bin/aldap-web
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/aldap-web", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/aldap-web"]

# ---------- runtime: scratch ----------
FROM scratch AS plain
ARG VERSION=dev
LABEL org.opencontainers.image.version="${VERSION}"
COPY --from=build-plain /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build-plain /out/aldap /usr/local/bin/aldap
COPY --from=build-plain /out/aldapctl /usr/local/bin/aldapctl
# The same directories as in the dhi image (see there).
COPY --from=build-plain /out/empty /var/lib
COPY --from=build-plain /out/empty /var/backups
COPY --from=build-plain /out/empty /run
COPY --from=build-plain --chown=65532:65532 /out/state/var/lib/ /var/lib/
COPY --from=build-plain --chown=65532:65532 /out/state/var/backups/ /var/backups/
COPY --from=build-plain --chown=65532:65532 /out/state/run/ /run/
USER 65532:65532
VOLUME ["/etc/aldap", "/var/lib/aldap", "/run/aldap"]
ENV ALDAP_CONFIG=/etc/aldap/aldap.toml
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/aldap", "check", "--quick"]
ENTRYPOINT ["/usr/local/bin/aldap"]
CMD ["run"]

# ---------- runtime: scratch, web container ----------
# No CA list of the system: the web container trusts the CA of core_ca_file only.
FROM scratch AS plain-web
ARG VERSION=dev
LABEL org.opencontainers.image.version="${VERSION}"
COPY --from=build-plain /out/aldap-web /usr/local/bin/aldap-web
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/aldap-web", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/aldap-web"]
