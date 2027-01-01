# Insigno

Insigno (technical name `aldap`: the commands, the containers, the settings and this repository) is the sign-in of an organization for its LDAP applications. Applications see only the directory a profile describes; the admin panel is called Insigno ALDAP. `server.mode` chooses how it works:

| Mode | What Insigno does |
|---|---|
| `proxy` (default) | stands between applications and Active Directory or any LDAPv3 server: a virtual directory, brute-force protection, telemetry for IDS/IPS; optionally 2FA codes in the password, the admin panel and a user page |
| `vault` | also keeps Insigno passwords and passwords of applications, which people set on the user page, so applications work while the directory does not answer |
| `standalone` | is the directory itself: users, groups and units, moved from another directory if there is one |

Insigno never writes to the upstream directory. With Active Directory it needs domain controllers on Windows Server 2012 R2 or newer.

**Windows:** Insigno on Windows is experimental: it has not been tested on Windows and is not recommended for production. The checklist is in `docs/windows.md`.

**Status:** before version 1.0; the stages done and planned are in `TASKS.md`. Tested against an in-memory directory and a Samba AD bench (`docs/samba.md`). Known limitations: `docs/limitations.md`.

## Quick start

Four ways to run it. Each needs: an AD (or the Samba test bench below), a read-only service account, and the CA certificate of your DCs. The images are not published to a registry: build them yourself (the Compose files use `aldap/aldap:latest`; pass another tag as `ALDAP_IMAGE`):

```sh
./build.sh --dhi                                   # Docker Hardened Images, needs: docker login dhi.io
#   → aldap/aldap:<version> and aldap/aldap:latest; the web container: aldap/aldap-web:<version> and aldap/aldap-web:latest
IMAGE=aldap/aldap VERSION=local ./build.sh --plain # public golang + scratch → aldap/aldap:local-plain, aldap/aldap-web:local-plain
```

### 1. Docker Compose (about 5 minutes)

```sh
cd deploy/quickstart                      # from the repository root
$EDITOR config/aldap.toml                 # the lines marked EDIT: DCs, service account, bases, UPN suffix
cp /path/to/your-ad-ca.pem config/ad-ca.pem
(
  umask 077                               # secret files and their directory: owner only
  mkdir -m 0700 -p secrets
  printf '%s' 'the AD service account password' > secrets/ad_pass
  openssl rand -hex 24 | tr -d '\n' > secrets/app_bind   # the password your application binds with
)
# Compose mounts secret files as they are on the host: make them readable by the image user only
# (rootless podman: `podman unshare chown 65532:65532 secrets/*`, docs/podman.md).
sudo chown 65532:65532 secrets/* && sudo chmod 0400 secrets/*
docker compose up -d --wait
docker compose exec aldap aldap check --online             # every DC, service bind, bases, audit
```

Point the application at `ldaps://<host>:1636` (host port `ALDAP_LDAPS_PORT`, default 1636; Insigno listens on 636 inside the container), base `ou=users,ou=app,dc=aldap`, bind DN `cn=app,ou=services,dc=aldap` with the password from `secrets/app_bind`, login attribute `userPrincipalName`. The application must trust Insigno's built-in CA:

```sh
docker compose cp aldap:/var/lib/aldap/ca/ca.crt ./aldap-ca.crt
LDAPTLS_CACERT=./aldap-ca.crt ldapsearch -LLL -H ldaps://127.0.0.1:1636 -x \
  -D cn=app,ou=services,dc=aldap -y <(sudo cat secrets/app_bind) \
  -b ou=users,ou=app,dc=aldap '(uid=*)' uid mail memberOf
```

Add the names clients use to `tls.san` (the certificate already has `localhost` and `127.0.0.1`).

**No AD at hand?** Use the Samba AD test bench (two DCs, 20 users, nested groups; `docs/samba.md`) instead of editing the configuration:

```sh
deploy/samba-dc/init.sh                                    # from the repository root: passwords + CA, git-ignored
docker compose -f deploy/samba-dc/compose.yml up -d --wait
cd deploy/quickstart
(
  umask 077
  mkdir -m 0700 -p secrets
  sudo cp ../samba-dc/secrets/svc_pass secrets/ad_pass
  openssl rand -hex 24 | tr -d '\n' > secrets/app_bind
)
sudo chown 65532:65532 secrets/* && sudo chmod 0400 secrets/*
docker compose -f compose.yml -f compose.bench.yml up -d --wait
```

The test users' password is in `deploy/samba-dc/secrets/user_pass` (e.g. `alice.adams@test.aldap`).

### 2. Rootless Podman with Quadlet

Runs as your user under systemd, with the client source address preserved (`Network=pasta`, `docs/podman.md`). Needs a systemd user session and Podman with Quadlet (the units are checked with `quadlet -dryrun` of Podman 4.9.3; a run under systemd is not verified yet, `docs/limitations.md`).

```sh
./build.sh --podman                    # DHI image as localhost/aldap/aldap:latest (podman login dhi.io)
mkdir -p ~/.config/aldap ~/.config/containers/systemd
cp deploy/quickstart/config/aldap.toml ~/.config/aldap/ && $EDITOR ~/.config/aldap/aldap.toml
cp /path/to/your-ad-ca.pem ~/.config/aldap/ad-ca.pem
printf '%s' 'the AD service account password' | podman secret create ad_pass -
openssl rand -hex 24 | tr -d '\n' | podman secret create app_bind -
cp deploy/podman/aldap.container ~/.config/containers/systemd/
systemctl --user daemon-reload && systemctl --user start aldap.service
loginctl enable-linger "$USER"         # keep running after logout
podman exec aldap aldap check --online
```

The unit publishes host port `6360` → container `636` (ports below 1024 rootless: `docs/podman.md`). `systemctl --user reload aldap` reloads without dropping connections. Socket activation (`aldap-app.socket`) is in `docs/podman.md`.

### 3. An application and Insigno in one stack

The application reaches `ldaps://aldap:636` over an internal network; the LDAP port is not published; the application's fixed address is exempt from per-IP limits but not from account locks and detectors (`docs/app-stack.md`).

```sh
cd deploy/app-stack
export APP_IMAGE=<image of your application>                    # required by compose.yml
$EDITOR config/aldap.toml && cp /path/to/your-ad-ca.pem config/ad-ca.pem
#   with the Samba bench instead: skip this, use "-f compose.yml -f compose.bench.yml" below
#   and ../samba-dc/secrets/svc_pass as secrets/ad_pass
mkdir -p trust
(
  umask 077
  mkdir -m 0700 -p secrets
  printf '%s' 'the AD service account password' > secrets/ad_pass
  openssl rand -hex 24 | tr -d '\n' > secrets/app_bind
)
sudo chown 65532:65532 secrets/* && sudo chmod 0400 secrets/*
docker compose up -d --wait aldap                               # first Insigno alone: it creates its CA
docker compose cp aldap:/var/lib/aldap/ca/ca.crt trust/aldap-ca.crt   # before the application starts (bind mount)
docker compose up -d
```

In the application: LDAP server `aldap`, port 636, LDAPS, base `ou=users,ou=app,dc=aldap`, authentication attribute `userPrincipalName`, service account `cn=app,ou=services,dc=aldap` with the password from `secrets/app_bind`; then the checklist in `docs/app-stack.md`.

### 4. Examples in `deploy/compose`

Four Compose examples, each a separate project; the web containers (`aldap/aldap-web`) reach the core over an internal network only. Steps of the first start: `docs/web.md`, «Running in containers».

| File | What runs |
|---|---|
| `proxy.yml` | the core alone, `proxy` mode without a store |
| `proxy-admin.yml` | the core in `proxy` mode with a store, and the admin panel on `https://localhost:8443` |
| `vault.yml` | the core in `vault` mode, the admin panel on `https://localhost:8443` and the user page on `https://localhost:8444`, where users set their Insigno passwords from a link; the second key half in a file or from a Keyholder (`docs/vault.md`) |
| `standalone.yml` | the core in `standalone` mode, Insigno as the directory itself (`docs/standalone.md`), with the admin panel on `https://localhost:8443` and the user page on `https://localhost:8444` |

## Install from a source archive

No release and no image is published. Download the source of `main` (Code → Download ZIP), check its commit with `unzip -z`, unpack it on the server into a new folder and build the images there with `build.sh`; no `.git` is needed. First installation, update and return to the previous version: `docs/install.md`; update from 0.19.3: `docs/update-from-0.19.md`.

## Documents
- `SPEC.md` — technical specification (normative); `TASKS.md` — implementation stages; `TESTING.md` — test strategy; `CLAUDE.md` — rules for the implementing agent
- `docs/config.md` — every configuration key; `aldap.toml.example` — a full example
- `docs/api.md` (+ `openapi.yaml`), `docs/web-api.md`, `docs/web.md`, `docs/vault.md`, `docs/standalone.md`, `docs/events.md` (+ `events.schema.json`), `docs/aldapctl.md`, `docs/trusted-system.md`
- `docs/security.md`, `docs/app-stack.md`, `docs/podman.md`, `docs/service.md`, `docs/windows.md`, `docs/proxy-protocol.md`
- `docs/install.md` — installation from a source archive; `docs/update-from-0.19.md` — update from 0.19.3; `docs/samba.md` — Samba AD test bench; `docs/release.md` — version and manual build; `docs/limitations.md` — known limitations; `docs/operations.md` — connections, keys, classes of data, logs, updates; `docs/DECISIONS.md` — decisions log
- `THIRD_PARTY_LICENSES.md`

License: MIT.
