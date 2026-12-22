---
paths:
  - "**/Dockerfile*"
  - "**/Containerfile*"
  - "**/*.Dockerfile"
  - "**/compose*.{yaml,yml}"
  - "**/docker-compose*.{yaml,yml}"
---

# Containers

## Runtime: rootless podman

- Compose files work unchanged with `podman compose` and `docker compose`. No Swarm features. Do not assume root or a Docker socket.
- Published ports are 1024 or higher (rootless podman cannot bind lower ports without a host setting). Addresses and ports are configurable.
- A bind-mounted host folder is given to the container user inside the user namespace: `podman unshare chown UID:GID <path>`.
- Start after a reboot: rootless podman has no daemon, so `restart:` alone is not enough. Document `loginctl enable-linger` and `systemctl --user enable podman-restart.service`.
- Resource limits need cgroup controllers delegated to the user; document how to check them.

## Production images: Docker Hardened Images (DHI)

- Build stage: the `-dev` variant of the DHI image. Runtime stage: the DHI runtime variant, without a shell or a package manager.
- Base images are passed as build arguments; release builds pin them by digest.
- Everything that needs a shell or a package manager happens in the build stage: compiling, installing dependencies with hashes, compiling translations, building CSS and assets, generating licence notices. The runtime stage gets only what runs, plus the shared libraries it needs.
- DHI needs a registry login, so images are built where the owner has it (for example the deployment server). Do not assume they build in CI or in a cloud agent session.
- Only the security audit may use ordinary base images (`audit.md`); they never reach a release.
- The production image is scanned for known vulnerabilities where it is built, before every release, with a scanner pinned by digest (for example Trivy or Grype). The build script runs the scan itself and stops the release on a critical or high finding with an available fix; an exception needs the owner's approval.
- Debugging: never add a shell to the runtime image. Use the `-dev` build stage or `docker debug`.

## Hardening and secrets

- A non-root user with a fixed UID and GID; `read_only: true` for the root filesystem with `tmpfs` for writable temporary paths; `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`.
- `mem_limit`, `cpus`, `pids_limit`; core dumps disabled (`ulimits: core: 0`); a health check that works without a shell.
- Data on local disk (named volumes or local paths), not on network shares.
- Secrets through compose secrets (`/run/secrets/*`) or `*_FILE` variables, never in the image, build arguments, `environment:`, logs or the repository. Each secret goes only to the container that needs it. A script that creates secrets never overwrites existing files and prints file names only.
