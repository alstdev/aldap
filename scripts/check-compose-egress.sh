#!/usr/bin/env bash
# Checks the way out of the web containers in the Compose examples
# (TESTING.md 475): the admin panel and the user page open from another host,
# their containers reach no address outside, neither over TCP nor by asking
# for a name, and the core reaches it. The examples alone hold this for a
# host that does not know the networks of the containers; for one that does,
# and for this host, the firewall rules of docs/web.md «Outgoing connections»
# are added and checked as well.
#
# Usage: scripts/check-compose-egress.sh [example...]
#   example: proxy-admin, vault, standalone (default: all three)
#   ALDAP_IMAGE, ALDAP_WEB_IMAGE  the images to run (default :latest); they
#                must be built before: the examples never pull them.
# Each example is started as docs/web.md describes, with placeholder secrets
# and self-signed certificates; its directory is never reached. The other
# host is a network namespace joined to this one by a virtual cable; nothing
# leaves this machine. Needs docker compose, root or sudo, ip, iptables,
# nsenter, curl, openssl and python3.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
export ALDAP_IMAGE="${ALDAP_IMAGE:-aldap/aldap:latest}" ALDAP_WEB_IMAGE="${ALDAP_WEB_IMAGE:-aldap/aldap-web:latest}"
ns="aldap-outside-$$" link="aldapout0"
here=198.51.100.1 there=198.51.100.2 # RFC 5737: this host and the other one
export ALDAP_ADMIN_ADDR=$here ALDAP_PORTAL_ADDR=$here ALDAP_LDAPS_PORT="${ALDAP_LDAPS_PORT:-16360}"
as_root=()
[ "$(id -u)" = 0 ] || as_root=(sudo)
work="$(mktemp -d)" project="" servers=() subnets=()

compose() { docker compose -p "$project" -f "$work/$example.yml" "$@"; }

# rules adds (-I) or removes (-D) the firewall rules of docs/web.md.
rules() {
  local subnet
  for subnet in "${subnets[@]}"; do
    "${as_root[@]}" iptables "$1" DOCKER-USER -s "$subnet" ! -d "$subnet" -m conntrack --ctstate NEW -j DROP
    "${as_root[@]}" iptables "$1" INPUT -s "$subnet" -m conntrack --ctstate NEW -j DROP
  done
}

cleanup() {
  local rc=$? pid
  rules -D 2>/dev/null || true
  if [ -n "$project" ]; then
    [ "$rc" -eq 0 ] || compose logs --no-color --tail 20 >&2 2>&1 || true
    compose --profile tools down -v >/dev/null 2>&1 || true
  fi
  for pid in "${servers[@]}" $("${as_root[@]}" ip netns pids "$ns" 2>/dev/null); do
    "${as_root[@]}" kill "$pid" 2>/dev/null || true
  done
  "${as_root[@]}" ip link del "$link" 2>/dev/null || true
  "${as_root[@]}" ip netns del "$ns" 2>/dev/null || true
  "${as_root[@]}" rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# step runs a compose command whose output matters only when it fails.
step() {
  local said
  said="$(compose "$@" 2>&1)" || fail "$example: compose $*: $said"
}

# The other host. Like any host of a network it does not know the networks of
# the containers, until way_back tells it.
"${as_root[@]}" ip netns add "$ns"
"${as_root[@]}" ip link add "$link" type veth peer name eth0 netns "$ns"
"${as_root[@]}" ip addr add "$here/24" dev "$link"
"${as_root[@]}" ip link set "$link" up
"${as_root[@]}" ip -n "$ns" addr add "$there/24" dev eth0
"${as_root[@]}" ip -n "$ns" link set eth0 up
way_back() { "${as_root[@]}" ip -n "$ns" route "$1" default via "$here"; }

# serve answers at an address of this host or, with a prefix, of the other one.
serve() {
  local addr="$1"
  shift
  "$@" python3 -I -c '
import http.server, socketserver, sys
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"reached")
socketserver.TCPServer.allow_reuse_address = True # after a run just before
socketserver.TCPServer((sys.argv[1], 8080), Page).serve_forever()' "$addr" >/dev/null 2>&1 &
  servers+=("$!")
  for _ in $(seq 1 50); do
    curl -sf --noproxy '*' --max-time 2 "http://$addr:8080/" >/dev/null && return
    sleep 0.2
  done
  fail "the stand-in at $addr does not answer"
}
serve "$here"
serve "$there" "${as_root[@]}" ip netns exec "$ns"

# in_net runs a program of this host in the network of a container.
in_net() {
  local pid
  pid="$(docker inspect -f '{{.State.Pid}}' "$(compose ps -q "$1")")"
  shift
  "${as_root[@]}" nsenter -t "$pid" -n "$@"
}

# out tells whether the container reaches an address over TCP: the other
# host without a second argument.
out() { in_net "$1" curl -sf --noproxy '*' --max-time 4 "http://${2:-$there}:8080/" 2>/dev/null | grep -q reached; }

# opens tells whether the page of a web container opens from the other host.
# The page is read whole first: grep -q leaves at the first form, and curl,
# still writing, would then fail the pipe.
opens() {
  local port=8443 page
  [ "$1" = admin ] || port=8444
  page="$("${as_root[@]}" ip netns exec "$ns" curl -sf --noproxy '*' --max-time 10 --cacert "$work/$example-$1.pem" \
    --connect-to "localhost:$port:$here:$port" -L "https://localhost:$port/" 2>/dev/null)" || return 1
  grep -qi '<form' <<<"$page"
}

# ask prints the answer code of the DNS of a container for a name: 0 found,
# 2 not asked any further.
ask() {
  in_net "$1" python3 -I -c '
import socket, sys
q = b"\0\1\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[1].split(".")) + b"\0\0\1\0\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(15)
s.sendto(q, ("127.0.0.11", 53))
print(s.recv(1500)[3] & 15)' "$2"
}

certificate() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost" -keyout "$2" -out "$1" 2>/dev/null
}

check() {
  local dir="$work/$example" webs=(admin) nets=(web panel) svc name status known=""
  [ "$example" = proxy-admin ] || { webs+=(portal); nets+=(users); }
  cp -R "$root/deploy/compose/$example" "$root/deploy/compose/$example.yml" "$work/"
  (
    umask 077
    mkdir -p "$dir/secrets"
    for name in ad_pass app_bind web_admin_token web_portal_token; do openssl rand -hex 32 | tr -d '\n' > "$dir/secrets/$name"; done
    for name in "${webs[@]}"; do certificate "$dir/secrets/${name}_cert" "$dir/secrets/${name}_key"; done
  )
  for name in "${webs[@]}"; do cp "$dir/secrets/${name}_cert" "$work/$example-$name.pem"; done
  certificate "$dir/aldap/ad-ca.pem" /dev/null
  chmod 0644 "$dir/aldap/ad-ca.pem"
  "${as_root[@]}" chown -R 65532:65532 "$dir/secrets"
  project="aldap-egress-$$-$example"
  step --profile tools run --rm -T aldapctl store init --dir /run/secrets --yes </dev/null
  openssl rand -hex 16 | step --profile tools run --rm -T aldapctl admin init --dir /run/secrets
  step up -d --wait aldap
  for name in "${webs[@]}"; do step cp aldap:/var/lib/aldap/ca/ca.crt "$dir/$name/aldap-ca.crt"; done
  step up -d --wait

  out aldap || fail "$example: the core does not reach the other host"
  for svc in "${webs[@]}"; do
    opens "$svc" || fail "$example: the page of $svc does not open from the other host"
    if out "$svc"; then fail "$example: the container of $svc reaches the other host"; fi
    [ "$(ask "$svc" aldap)" = 0 ] || fail "$example: $svc does not find the core by its name"
    [ "$(ask "$svc" outside.example.org)" = 2 ] || fail "$example: a name asked by $svc goes to an outside DNS server"
  done
  # A host with a way back to the containers, and this host itself, are closed
  # by the firewall rules of docs/web.md. What they reach without the rules is
  # only told: it depends on the engine and on the kernel.
  way_back add
  for svc in "${webs[@]}"; do
    if out "$svc"; then known+=" $svc"; fi
  done
  subnets=()
  for name in "${nets[@]}"; do subnets+=("$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "${project}_$name")"); done
  rules -I
  for svc in "${webs[@]}"; do
    if out "$svc"; then fail "$example: with the firewall rules $svc reaches a host that knows its network"; fi
    if out "$svc" "$here"; then fail "$example: with the firewall rules $svc reaches this host"; fi
    opens "$svc" || fail "$example: with the firewall rules the page of $svc does not open from the other host"
  done
  out aldap || fail "$example: with the firewall rules the core does not reach the other host"
  rules -D
  subnets=()
  way_back del
  # The programs limit themselves too, where the kernel can (6.7 or newer).
  status="$(compose exec -T aldap aldapctl status)"
  [ "$(grep -c '^web container ' <<<"$status")" = "${#webs[@]}" ] || fail "$example: aldapctl status does not name each web container: $status"
  if grep -qs landlock /sys/kernel/security/lsm && printf '6.7\n%s\n' "$(uname -r)" | sort -VC; then
    grep -q 'NOT LIMITED' <<<"$status" && fail "$example: the connections of a web container are not limited: $status"
  fi
  compose --profile tools down -v >/dev/null 2>&1
  project=""
  echo "ok: $example: ${webs[*]}: the page opens from another host, no way out; the core gets out"
  echo "    with the firewall rules: no way to a host that knows the networks of the containers (without them:${known:- none}), nor to this host"
  sed -n 's/^web container /    /p' <<<"$status"
}

[ $# -gt 0 ] || set -- proxy-admin vault standalone
for example in "$@"; do
  case "$example" in
    proxy-admin|vault|standalone) check ;;
    *) echo "usage: $0 [proxy-admin|vault|standalone]..." >&2; exit 2 ;;
  esac
done
