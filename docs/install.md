# Installing from a source archive

Insigno is installed from the source code of the `main` branch. No release and no image is
published (SPEC §24.6): the archive is copied to the server and the images are built there.
`main` holds the tested `proxy` and `vault` line; work in progress lives in the `develop` branch
and reaches `main` only after its security audit (SPEC §24.7).

## Host requirements

- Linux on amd64 or arm64 with Docker Engine and Docker Compose v2, or rootless Podman with
  Quadlet (`docs/podman.md`).
- `unzip`, and enough disk space for the base images and the build cache.
- During the build, outbound access to the base image registry (`dhi.io` for `--dhi`, Docker Hub
  for `--plain`) and to the Go module proxy (`proxy.golang.org`). Nothing is downloaded at run
  time.
- For `--dhi`: a Docker Hub account with access to Docker Hardened Images and a personal access
  token for `docker login dhi.io` (Podman: `podman login dhi.io`).

The layout used below keeps the source of each version apart from the running configuration, so
an update never touches the configuration, the secrets or the store:

```
/opt/aldap/src/<version>/   one folder per unpacked archive
/opt/aldap/run/             the Compose file, the configuration and the secrets
```

## Checking the archive

On the repository page: Code → Download ZIP on the `main` branch. An archive made by GitHub
carries the commit it was made from as its comment:

```sh
unzip -z aldap-main.zip
```

The line after `Archive:` is the commit identifier. Compare it with the latest commit of `main`
on the repository page (Commits). The version is the file `VERSION` inside the archive.

## First installation

```sh
v=<version>                                    # the content of VERSION in the archive
sudo mkdir -p /opt/aldap/src/$v /opt/aldap/run
sudo unzip -q aldap-main.zip -d /opt/aldap/src/$v
cd /opt/aldap/src/$v/*/                        # the one folder of the archive
docker login dhi.io
./build.sh --dhi                               # Podman: ./build.sh --podman --dhi
```

`build.sh` needs no `.git`: the version comes from `VERSION`, the commit is reported as `none`.
It builds `aldap/aldap:v<version>` and `aldap/aldap-web:v<version>`, and tags both `latest`.
Check the result:

```sh
docker run --rm aldap/aldap:v$v version        # aldap v<version> (commit none, …)
```

Then copy the Compose example that matches the mode (`README.md`, «Examples in
`deploy/compose`») to the run folder, once:

```sh
sudo cp -r deploy/compose/vault.yml deploy/compose/vault /opt/aldap/run/
cd /opt/aldap/run
```

The commands below use `vault.yml`; for another example its file and folder take their place
(`standalone.yml` and `standalone` for the own directory).

Edit the configuration and create the secret files as the header of the Compose file and
`docs/web.md` («Running in containers») describe, then start it:

```sh
docker compose -f vault.yml up -d --wait
docker compose -f vault.yml exec aldap aldap check --online
```

Podman with Quadlet: `docs/podman.md`.

## Update

**From 0.19.3:** follow [update-from-0.19.md](update-from-0.19.md). That update changes who signs in and where a
setting is decided, and each change has its step there. 0.19.3 is the only older version an update is
supported from.

Every later update:

1. Back up the store (modes with a store, `docs/vault.md` «Backup and restore»), and keep the
   key halves in force with the backup. Copy the configuration and the Compose file too:

   ```sh
   cd /opt/aldap/run
   docker compose -f vault.yml exec aldap aldapctl store backup --out /var/lib/aldap/backup.tar --force
   docker compose -f vault.yml cp aldap:/var/lib/aldap/backup.tar ./backup-$(date -u +%Y%m%d).tar
   ```

2. Check and unpack the new archive into a new folder and build it, as in the first
   installation. The images of the previous version stay under their version tag.
3. Read the `CHANGELOG.md` sections between the two versions. Compare the Compose example of the new
   source with the one in use and carry over the changes:

   ```sh
   diff -r /opt/aldap/src/<new>/*/deploy/compose/vault /opt/aldap/run/vault
   diff /opt/aldap/src/<new>/*/deploy/compose/vault.yml /opt/aldap/run/vault.yml
   ```

4. Check the settings in force with the new image while the old version runs: the check asks the running core
   for what is set in the admin panel, so it needs the socket of the core, which is in a volume of its container.

   ```sh
   cd /opt/aldap/run
   docker run --rm --network none --read-only --cap-drop ALL \
     --volumes-from "$(docker compose -f vault.yml ps -q aldap)" \
     -e ALDAP_CONFIG=/etc/aldap/aldap.toml \
     --entrypoint /usr/local/bin/aldap aldap/aldap:v<new> check
   ```

   The exit code 1 names what stops the start, and every application, receiver of events and token that gets no
   data after the update, with the key to set ([operations.md](operations.md) «The order of an update»). Correct the
   file and repeat the check until the exit code is 0.
   `podman run` has the same options (`--volumes-from`). The Quadlet units keep the socket in the memory
   of the container, so there the check warns that the recipients of the admin panel were not checked: look the
   applications up in the admin panel.

5. Write the new version into `.env` and restart the core and the web containers together:

   ```sh
   printf 'ALDAP_IMAGE=aldap/aldap:v<new>\nALDAP_WEB_IMAGE=aldap/aldap-web:v<new>\n' > .env
   docker compose -f vault.yml up -d --wait
   ```

   An unknown or invalid key stops the start with the name of the key (`docs/config.md`).

## Returning to the previous version

Pin the previous images and restart:

```sh
cd /opt/aldap/run
printf 'ALDAP_IMAGE=aldap/aldap:v<previous>\nALDAP_WEB_IMAGE=aldap/aldap-web:v<previous>\n' > .env
docker compose -f vault.yml up -d --wait
```

A newer version may have migrated the store: an older binary refuses a newer store schema and does
not start (`docs/vault.md`). In that case stop the core, restore the backup taken before the
update (`docs/vault.md` «Backup and restore») and start again. Keys added to the configuration by
the newer version are unknown to the older one and stop its start; remove them first.
