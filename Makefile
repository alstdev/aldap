SHELL := /bin/bash
.DEFAULT_GOAL := help

MODULE      ?= aldap
# The project version (docs/release.md «Version»); a release passes its tag.
VERSION     ?= v$(strip $(file < VERSION))
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE        ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS     := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
# Not GOFLAGS: a variable of the environment with that name belongs to the go
# command, and make would hand this value to every go it starts.
BUILD_FLAGS := -trimpath -buildvcs=false
# Binaries are static (CGO_ENABLED=0); tests need cgo for -race.

DIST        := dist
PLATFORMS   := linux/amd64 linux/arm64 windows/amd64
# The web container runs only as a Linux container.
WEB_PLATFORMS := linux/amd64 linux/arm64
COVER_MIN   ?= 80
# Per-package minimums of TESTING.md «Пороги покриття» (scripts/cover-packages.sh).
COVER_PKGS  ?= internal/ldapfilter=90 internal/vdir=85 internal/config=85 internal/ratelimit=85 internal/ids=85 \
	internal/events=85 internal/upstream=80 internal/api=80 internal/cache=80 internal/notify=75 internal/listener=70 \
	internal/store=85 internal/keyholder=85 internal/dirstate=85 internal/vault=85 internal/totp=85 internal/webapi=85 \
	internal/web=85 internal/web/core=85 internal/web/ui=85 internal/web/admin=85 internal/web/portal=85 \
	internal/directory=85 internal/migrate=85 internal/privacy=85 internal/appstore=85 \
	internal/breached=85 internal/netguard=85 internal/inactivity=85 internal/signin=85 internal/chain=85 \
	internal/ciphers=95 internal/term=85 internal/egress=60

# golangci-lint is pinned; the job lint of ci.yml names the same version
# (TestStage38b_ToolsPinned).
GOLANGCI_VERSION ?= v2.16.0
GOLANGCI    := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)
# govulncheck is pinned (docs/DECISIONS.md); v1.8.0+ requires Go >= 1.26.
GOVULN_VERSION ?= v1.9.0
GOVULN      := go run golang.org/x/vuln/cmd/govulncheck@$(GOVULN_VERSION)
# go-licenses is built for the host and run with GOOS=linux and GOOS=windows
# (scripts/licenses.sh); `go run` would build it for the target GOOS.
GOLICENSES_VERSION ?= v1.6.0
GOLICENSES_BIN := artifacts/bin/go-licenses
# gotestsum is pinned (docs/DECISIONS.md). On GitHub Actions the output is
# grouped per test and failed tests are annotated (scripts/ci-annotate.sh).
GOTESTSUM_VERSION ?= v1.13.0
GOTESTSUM   := go run gotest.tools/gotestsum@$(GOTESTSUM_VERSION)
GOTESTSUM_FLAGS ?=
ifdef GITHUB_ACTIONS
GOTESTSUM_FLAGS += --format github-actions --post-run-command scripts/ci-annotate.sh
endif

ALLOWED_LICENSES := MIT,BSD-2-Clause,BSD-3-Clause,ISC,Apache-2.0,Zlib,Unlicense

.PHONY: help
help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS=":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build binaries for all platforms into dist/
	@mkdir -p $(DIST)
	@for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; ext=""; [ "$$os" = "windows" ] && ext=".exe"; \
	  echo "building $$os/$$arch"; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build $(BUILD_FLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/aldap_$${os}_$${arch}$$ext ./cmd/aldap || exit 1; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build $(BUILD_FLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/aldapctl_$${os}_$${arch}$$ext ./cmd/aldapctl || exit 1; \
	done
	@for p in $(WEB_PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; \
	  echo "building aldap-web $$os/$$arch"; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build $(BUILD_FLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/aldap-web_$${os}_$${arch} ./cmd/aldap-web || exit 1; \
	done

.PHONY: windows-ctl
windows-ctl: ## Cross-compile and vet aldapctl for windows/amd64 (tests compiled too)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(BUILD_FLAGS) -o /dev/null ./cmd/aldapctl
	GOOS=windows GOARCH=amd64 go vet ./cmd/aldapctl/ ./cmd/aldap/ ./internal/api/ ./internal/store/
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go test -c -o /dev/null ./cmd/aldapctl/

.PHONY: build-local
build-local: ## Build for current platform into dist/
	@mkdir -p $(DIST)
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/aldap ./cmd/aldap
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/aldapctl ./cmd/aldapctl
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/aldap-web ./cmd/aldap-web

.PHONY: test
test: ## Unit tests with race detector and coverage gate
	@mkdir -p artifacts
	CGO_ENABLED=1 $(GOTESTSUM) $(GOTESTSUM_FLAGS) --junitfile artifacts/junit.xml --jsonfile artifacts/test.json -- -race -coverprofile=artifacts/coverage.out -covermode=atomic ./...
	@go tool cover -func=artifacts/coverage.out | tail -1 | awk -v min=$(COVER_MIN) '{gsub("%","",$$3); if ($$3+0 < min) {printf "coverage %s%% < %s%%\n",$$3,min; exit 1} else printf "coverage %s%%\n",$$3}'
	@scripts/cover-packages.sh artifacts/coverage.out $(COVER_PKGS)
	@go tool cover -html=artifacts/coverage.out -o artifacts/coverage.html

.PHONY: integration
integration: ## Integration tests against in-memory LDAP and e2e clients
	@mkdir -p artifacts
	CGO_ENABLED=1 $(GOTESTSUM) $(GOTESTSUM_FLAGS) --junitfile artifacts/junit-integration.xml --jsonfile artifacts/integration.json -- -race -tags integration -timeout 20m ./...

.PHONY: integration-linux
# Linux server bench (deploy/linux-client, docs/standalone.md "Connecting a
# Linux server"): the test starts a standalone daemon on 127.0.0.1 and the
# image in the host network; SSSD reads users, groups and SSH keys from it,
# OpenSSH signs them in. LINUX_BUILD_FLAGS passes extra docker build flags
# (a proxy, an apt CA as the build secret apt_ca).
LINUX_IMAGE ?= aldap-linux-client:test
LINUX_BUILD_FLAGS ?=
integration-linux: ## Integration tests of a Linux server (SSSD, OpenSSH) in Docker
	@mkdir -p artifacts
	docker build $(LINUX_BUILD_FLAGS) -t $(LINUX_IMAGE) deploy/linux-client
	ALDAP_TEST_LINUX_IMAGE=$(LINUX_IMAGE) \
	CGO_ENABLED=1 $(GOTESTSUM) $(GOTESTSUM_FLAGS) --junitfile artifacts/junit-linux.xml --jsonfile artifacts/linux.json -- -race -tags integration_linux -run '^TestLinux_' -timeout 10m ./cmd/aldap/

.PHONY: integration-load
# Load test of the own directory (docs/standalone.md, "Load"): 10,000 users,
# 1,000 groups. Without -race, which slows the daemon several times; the
# report goes to artifacts/load.txt.
integration-load: ## Load test of standalone: 10,000 users, 1,000 groups (slow)
	@mkdir -p artifacts
	ALDAP_TEST_LOAD_REPORT=$(CURDIR)/artifacts/load.txt \
	$(GOTESTSUM) $(GOTESTSUM_FLAGS) --junitfile artifacts/junit-load.xml --jsonfile artifacts/load.json -- -tags integration_load -run '^TestLoad_' -count=1 -timeout 20m ./cmd/aldap/

.PHONY: integration-samba
# Samba AD bench (deploy/samba-dc, docs/samba.md): init.sh generates the passwords
# and the LDAPS CA into deploy/samba-dc/secrets/ (git-ignored) and exports the CA
# to testdata/samba-ca.pem; two DCs on 127.0.0.1:6636 and :6637.
SAMBA_COMPOSE := $(CURDIR)/deploy/samba-dc/compose.yml
SAMBA_SECRETS := $(CURDIR)/deploy/samba-dc/secrets
integration-samba: ## Integration tests against Samba AD DC in Docker
	@mkdir -p artifacts
	deploy/samba-dc/init.sh
	docker compose -f $(SAMBA_COMPOSE) up -d --wait --wait-timeout 300
	ALDAP_TEST_SAMBA_URL=ldaps://127.0.0.1:6636,ldaps://127.0.0.1:6637 \
	ALDAP_TEST_SAMBA_BIND_DN="CN=svc-aldap,CN=Users,DC=test,DC=aldap" \
	ALDAP_TEST_SAMBA_BIND_PASSWORD_FILE=$(SAMBA_SECRETS)/svc_pass \
	ALDAP_TEST_SAMBA_USER_PASSWORD_FILE=$(SAMBA_SECRETS)/user_pass \
	ALDAP_TEST_SAMBA_ADMIN_PASSWORD_FILE=$(SAMBA_SECRETS)/admin_pass \
	ALDAP_TEST_SAMBA_CA=$(CURDIR)/testdata/samba-ca.pem \
	ALDAP_TEST_SAMBA_COMPOSE=$(SAMBA_COMPOSE) \
	CGO_ENABLED=1 $(GOTESTSUM) $(GOTESTSUM_FLAGS) --junitfile artifacts/junit-samba.xml --jsonfile artifacts/samba.json -- -race -tags integration_samba -run '^TestSamba_' -timeout 10m ./cmd/aldap/ ; rc=$$?; \
	docker compose -f $(SAMBA_COMPOSE) logs --no-color > artifacts/samba.log 2>&1 || true; \
	docker compose -f $(SAMBA_COMPOSE) down -v; exit $$rc

.PHONY: fuzz
fuzz: ## Fuzz parsers for 2 minutes each
	go test -run=^$$ -fuzz=FuzzParseFilter -fuzztime=2m ./internal/ldapfilter/
	go test -run=^$$ -fuzz=FuzzParseDN -fuzztime=2m ./internal/ldapfilter/
	go test -run=^$$ -fuzz=FuzzParseMessage -fuzztime=2m ./internal/listener/
	go test -run=^$$ -fuzz=FuzzSplitPassword -fuzztime=2m ./internal/totp/
	go test -run=^$$ -fuzz=FuzzParseCode -fuzztime=2m ./internal/vault/
	go test -run=^$$ -fuzz=FuzzImportedScheme -fuzztime=2m ./internal/vault/
	go test -run=^$$ -fuzz=FuzzParseLDIF -fuzztime=2m ./internal/migrate/
	go test -run=^$$ -fuzz=FuzzParseCSV -fuzztime=2m ./internal/migrate/
	go test -run=^$$ -fuzz=FuzzParsePasswordModify -fuzztime=2m ./internal/listener/
	go test -run=^$$ -fuzz=FuzzParsePasswordReplace -fuzztime=2m ./internal/listener/

.PHONY: lint
lint: ## golangci-lint
	$(GOLANGCI) run ./...

.PHONY: vet
vet: ## go vet
	go vet ./...

.PHONY: vuln
vuln: ## govulncheck: the product and the tools of tools/go.mod
	$(GOVULN) ./...
	$(GOVULN) -C tools tool

.PHONY: licenses
licenses: ## Check dependency licenses and regenerate THIRD_PARTY_LICENSES.md
	@mkdir -p artifacts/bin
	GOBIN=$(abspath artifacts/bin) go install github.com/google/go-licenses@$(GOLICENSES_VERSION)
	scripts/licenses.sh $(GOLICENSES_BIN) scripts/licenses.tpl $(ALLOWED_LICENSES) > THIRD_PARTY_LICENSES.md.tmp
	mv THIRD_PARTY_LICENSES.md.tmp THIRD_PARTY_LICENSES.md

.PHONY: shellcheck
shellcheck: ## shellcheck all scripts
	shellcheck -x build.sh $(wildcard scripts/*.sh) $(wildcard deploy/samba-dc/*.sh) $(wildcard deploy/linux-client/*.sh)

.PHONY: browser
browser: ## The user page link, the key of the admin panel session and the draft in a real Chromium (ALDAP_CHROMIUM or chromium on PATH)
	go test -tags browser -run '^TestBrowser_' -count=1 -timeout 5m ./internal/web/portal/ ./internal/web/admin/

.PHONY: web-compat
web-compat: ## Browser compatibility of the web interface (SPEC §20.6), with a planted-sample self-test
	scripts/check-web-compat.sh --self-test
	scripts/check-web-compat.sh internal/web

.PHONY: privacy
privacy: ## Personal and session data check of the tree and commits (FORBIDDEN_TOKENS from the environment)
	scripts/check-privacy.sh

.PHONY: secrets
secrets: ## Secret scan of the full history (gitleaks pinned in tools/go.mod), with a planted-secret self-test
	scripts/check-secrets.sh

.PHONY: docs-check
docs-check: ## Documentation checks: relative links in Markdown files
	scripts/check-docs.sh

.PHONY: ci
ci: lint vet vuln licenses windows-ctl test integration shellcheck web-compat privacy secrets docs-check ## Everything except Samba

.PHONY: docker-plain
docker-plain: ## Build container with public golang/scratch images (local testing)
	./build.sh --plain

.PHONY: docker-dhi
docker-dhi: ## Build container with Docker Hardened Images (requires docker login dhi.io)
	./build.sh --dhi

.PHONY: clean
clean: ## Remove build artifacts
	rm -rf $(DIST) artifacts
