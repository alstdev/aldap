#!/usr/bin/env bash
# Checks the socket directory of the core in a container (TESTING.md 213):
# the core of the quick start example (deploy/quickstart) creates its IPC
# socket in /run/aldap, which is owned by uid 65532 with mode 0700, and
# `aldapctl status` answers through it.
#
# Usage: scripts/check-socket-dir.sh docker|podman
#   ALDAP_IMAGE  the core image to run (default aldap/aldap:latest); it must
#                be built for the engine: the example never pulls it.
# docker runs `docker compose`; podman runs `podman compose` (the provider it
# finds: Docker Compose or podman-compose) and then the same core with the
# options of the Quadlet unit deploy/podman/aldap.container for /run/aldap.
# The example gets placeholder secrets and a throwaway CA for its directory;
# the directory itself is never reached.
set -euo pipefail

engine="${1:-}"
case "$engine" in
  docker|podman) ;;
  *) echo "usage: $0 docker|podman" >&2; exit 2 ;;
esac
root="$(cd "$(dirname "$0")/.." && pwd)"
project="aldap-sockcheck-$$"
work="$(mktemp -d)"
export ALDAP_IMAGE="${ALDAP_IMAGE:-aldap/aldap:latest}"
# A free host port above 1024 for the LDAPS port of the example.
export ALDAP_LDAPS_PORT="${ALDAP_LDAPS_PORT:-16360}"

compose() { "$engine" compose -p "$project" -f "$work/compose.yml" "$@"; }

quadlet=""
cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    compose logs --no-color aldap 2>&1 | tail -n 40 >&2 || true
    [ -z "$quadlet" ] || podman logs "$quadlet" 2>&1 | tail -n 40 >&2 || true
  fi
  [ -z "$quadlet" ] || podman rm -f -v "$quadlet" >/dev/null 2>&1 || true
  compose down -v >/dev/null 2>&1 || true
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# The example as a user gets it, with placeholder secrets readable by the
# image user (uid 65532) and a CA certificate for tls_ca_file.
cp -R "$root/deploy/quickstart/." "$work/"
mkdir -p "$work/secrets"
printf 'placeholder-not-a-password' > "$work/secrets/ad_pass"
printf 'placeholder-not-a-password' > "$work/secrets/app_bind"
chmod 0644 "$work/secrets/ad_pass" "$work/secrets/app_bind"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=socket check CA" -keyout /dev/null -out "$work/config/ad-ca.pem" 2>/dev/null
chmod 0644 "$work/config/ad-ca.pem"

# The output of compose goes to the log only on a failure.
if ! up="$(compose up -d aldap 2>&1)"; then
  fail "compose up failed: $up"
fi

cid=""
for _ in $(seq 1 30); do
  cid="$("$engine" ps -q --filter "label=com.docker.compose.project=${project}" --filter "label=com.docker.compose.service=aldap" | head -n 1)"
  [ -n "$cid" ] && break
  sleep 1
done
[ -n "$cid" ] || fail "the core container of the example did not start"

# status asks the core in container $1 over its socket, as an
# administrator does: `aldapctl status` answers with the version line.
status() {
  local out=""
  for _ in $(seq 1 60); do
    if out="$("$engine" exec "$1" aldapctl status 2>&1)"; then
      printf '%s\n' "$out" | grep -q '^aldap ' && return 0
      fail "aldapctl status answered without the version line: $out"
    fi
    sleep 1
  done
  fail "aldapctl status did not answer over /run/aldap/aldap.sock: $out"
}

status "$cid"

# Owner and mode of the directory and the socket, read on the host side of
# the mount: the image has no shell. Rootless podman reads them in its user
# namespace, where the ids are those of the container.
src="$("$engine" inspect -f '{{range .Mounts}}{{if eq .Destination "/run/aldap"}}{{.Source}}{{end}}{{end}}' "$cid")"
[ -n "$src" ] || fail "/run/aldap is not a mount of its own"
if [ "$engine" = podman ] && [ "$(id -u)" != 0 ]; then
  st=(podman unshare stat)
elif [ "$(id -u)" != 0 ]; then
  st=(sudo stat)
else
  st=(stat)
fi
dir="$("${st[@]}" -c '%u %g %a' "$src")"
[ "$dir" = "65532 65532 700" ] || fail "/run/aldap is '$dir', want '65532 65532 700'"
sock="$("${st[@]}" -c '%F %u %a' "$src/aldap.sock")"
[ "$sock" = "socket 65532 600" ] || fail "/run/aldap/aldap.sock is '$sock', want 'socket 65532 600'"

echo "ok: ${engine} compose: /run/aldap ${dir}, aldap.sock ${sock#socket }, aldapctl status answers"

[ "$engine" = podman ] || exit 0

# The Quadlet unit: the host user is the image user (keep-id) and Podman
# gives the tmpfs to it ("U"); without that the core cannot create its
# socket. The options are those of deploy/podman/aldap.container; no
# network is needed for the socket.
opts="$(sed -n 's|^Tmpfs=\(/run/aldap:.*\)$|\1|p' "$root/deploy/podman/aldap.container")"
[ -n "$opts" ] || fail "deploy/podman/aldap.container has no Tmpfs of /run/aldap"
quadlet="$(podman run -d --network=none --read-only --cap-drop=all \
  --security-opt=no-new-privileges --sysctl=net.ipv4.ip_unprivileged_port_start=0 \
  --userns keep-id:uid=65532,gid=65532 \
  --tmpfs "$opts" -v "$work/config:/etc/aldap:ro" \
  -v "$work/secrets/ad_pass:/run/secrets/ad_pass:ro" \
  -v "$work/secrets/app_bind:/run/secrets/app_bind:ro" \
  -e ALDAP_CONFIG=/etc/aldap/aldap.toml "$ALDAP_IMAGE")"
status "$quadlet"
echo "ok: podman run with --tmpfs ${opts}: aldapctl status answers"
