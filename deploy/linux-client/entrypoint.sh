#!/usr/bin/env bash
# Starts the Linux server of the test bench: SSSD with the settings given in
# /run/bench (sssd.conf, aldap-ca.crt), then sshd on SSHD_PORT (22 by default).
# Ready when both run: /run/bench-ready (health check).
set -euo pipefail

# SSSD reads its configuration only from a file of root with mode 0600.
install -m 0600 -o root -g root /run/bench/sssd.conf /etc/sssd/sssd.conf
install -m 0644 -o root -g root /run/bench/aldap-ca.crt /etc/sssd/aldap-ca.crt

ssh-keygen -A >/dev/null
mkdir -p /run/sshd
sssd --logger=stderr -D
for _ in $(seq 1 50); do
  [ -S /var/lib/sss/pipes/nss ] && break
  sleep 0.2
done
touch /run/bench-ready
exec /usr/sbin/sshd -D -e -p "${SSHD_PORT:-22}"
