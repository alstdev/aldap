# syntax=docker/dockerfile:1.7
# A Linux server for `make integration-linux` (test bench only, never production):
# SSSD reads users, groups and SSH keys from a profile of Insigno, OpenSSH signs
# the users in (docs/standalone.md, "Connecting a Linux server").
# Ubuntu's SSSD and OpenSSH packages; Dependabot updates the digest.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

# An optional build secret `apt_ca` (a CA bundle) switches apt to HTTPS through a
# TLS-intercepting proxy; without it the image's default sources are used.
RUN --mount=type=secret,id=apt_ca,required=false \
    set -eu; \
    if [ -s /run/secrets/apt_ca ]; then \
      sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources; \
      install -m 0644 /run/secrets/apt_ca /tmp/apt_ca; \
      echo 'Acquire::https::CaInfo "/tmp/apt_ca";' > /etc/apt/apt.conf.d/99build-ca; \
    fi; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      sssd-ldap libnss-sss libpam-sss openssh-server ca-certificates; \
    pam-auth-update --enable mkhomedir; \
    rm -f /etc/apt/apt.conf.d/99build-ca /tmp/apt_ca; \
    rm -rf /var/lib/apt/lists/*

# The settings of docs/standalone.md: SSH keys from SSSD, and the account
# check of SSSD required for every user who is not in /etc/passwd, right
# after the accounts of the system (common-account). sssd.conf and the CA
# certificate of Insigno are given at the start (entrypoint.sh).
COPY sshd_config /etc/ssh/sshd_config.d/aldap.conf
COPY pam_sshd entrypoint.sh /opt/bench/
RUN set -eu; \
    sed -i '/^@include common-account/r /opt/bench/pam_sshd' /etc/pam.d/sshd; \
    grep -q '^account    required                    pam_sss.so' /etc/pam.d/sshd; \
    chmod 0755 /opt/bench/entrypoint.sh

HEALTHCHECK --interval=2s --timeout=3s --start-period=30s --retries=30 \
  CMD ["/bin/bash", "-c", "test -f /run/bench-ready"]
ENTRYPOINT ["/opt/bench/entrypoint.sh"]
