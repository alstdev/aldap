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

1. Back up the store (modes with a store, `docs/vault.md` «Backup and restore»), and keep the
   key halves in force with the backup:

   ```sh
   cd /opt/aldap/run
   docker compose -f vault.yml exec aldap aldapctl store backup --out /var/lib/aldap/backup.tar --force
   docker compose -f vault.yml cp aldap:/var/lib/aldap/backup.tar ./backup-$(date -u +%Y%m%d).tar
   ```

2. Check and unpack the new archive into a new folder and build it, as in the first
   installation. The images of the previous version stay under their version tag.
3. Check the settings in force with the new image while the old version runs: the check asks the running core
   for what is set in the admin panel, so it needs the socket of the core, which is in a volume of its container.

   ```sh
   cd /opt/aldap/run
   docker run --rm --network none --read-only --cap-drop ALL \
     --volumes-from "$(docker compose -f vault.yml ps -q aldap)" \
     -e ALDAP_CONFIG=/etc/aldap/aldap.toml \
     --entrypoint /usr/local/bin/aldap aldap/aldap:v<new> check
   ```

   The exit code 1 names every application, receiver of events and token that gets no data after the update,
   with the key to set ([operations.md](operations.md) «The order of an update»).
   The command was tried with Docker; `podman run` has the same options (`--volumes-from`). The Quadlet units keep the socket in the memory
   of the container, so there the check warns that the recipients of the admin panel were not checked: look the
   applications up in the admin panel.

4. Read the `CHANGELOG.md` section of the new version. Compare the Compose example of the new
   source with the one in use and carry over the changes:

   ```sh
   diff -r /opt/aldap/src/<new>/*/deploy/compose/vault /opt/aldap/run/vault
   diff /opt/aldap/src/<new>/*/deploy/compose/vault.yml /opt/aldap/run/vault.yml
   ```

   **An update from a version before 0.98.0:** does a system without HTTPS stand below the name of the
   user page or of the admin panel, such as a printer at `http://printer.intranet.example.org` for a page at
   `https://intranet.example.org`? Then set `hsts_include_subdomains = false` in the `web.toml` of that
   page before step 6. Otherwise the browsers of the people stop opening that system for up to a year
   (`docs/web.md` «HTTPS for the names below the page»).

   **An update from a version before 0.99.0** with a directory of `kind = "generic"` and
   `id_attribute`: make sure the server gets both halves of the key at the first start. Until the
   store opens for the first time, everybody of such a directory may be refused (`docs/limitations.md`).

   **An update from a version before 0.100.0:**
   - a 2FA code now works only while the authenticator app shows it, 30 seconds. Check that the server
     takes the time from a time service (`timedatectl` shows `System clock synchronized: yes`) and tell
     people to leave the automatic time on their phones on. Where clocks cannot be exact, set
     `[totp] tolerance = 1` (`docs/config.md`);
   - a new password no longer needs an upper-case letter, a lower-case letter, a digit and a symbol.
     When your organization requires them, set `require_upper`, `require_lower`, `require_digit` and
     `require_symbol` of `[vault.policy]` to `true`.

   **An update from a version before 0.101.0:**
   - the pages stand behind a reverse proxy: after the update, sign in to the admin panel and look at the
     overview. The alert «The address of a proxy is seen instead of people's addresses» names the proxy
     to correct (`docs/web.md`);
   - `trusted_proxies` of a web container holds a network, such as `192.0.2.0/24`: replace it with the
     addresses of the proxies. The log of the start names each network;
   - update the core and the web containers together.

   **An update from a version before 0.102.0:**
   - update the core and the admin panel together: an older admin panel does not take the new identifier the
     core gives a session after each 2FA code, so 10 seconds later the session ends with an alert about a
     taken cookie;
   - a rule of a monitoring system that looks for `api_call` with the status `401` or `403` looks for
     `api_denied` instead; the event comes at the end of the minute, with the number of the refusals;
   - an operator no longer blocks or unblocks an account with a role in the admin panel, and a system with a
     token of `locks:write` neither. The blocks that exist are lifted by the role `admin`;
   - a system that writes dates of birth into the own directory needs a token with the scope `admin`.

   **An update from a version before 0.103.0:**
   - every file the configuration names is a regular file: certificates, keys and CA bundles of at most
     4 MiB, the file of a mock application of at most 16 MiB, templates of `template_dir` of at most
     64 KiB each. A larger file, a pipe or a device stops the start with its name;
   - after the update, look at the notices of the admin panel: values of the admin panel that do not apply are
     listed there, each group with its reason.

   **An update from a version before 0.104.0:**
   - `logrotate` or another program must not move, compress or cut the file of `[events.file]`: every line
     has the hash of the one before, and the check of the logs reports the break. Take the path out of its
     rules and set `max_size_mb` and `max_files` of `[events.file]` instead;
   - in `proxy` without `[store]` you may now set `[privacy] seal_dir` (a directory of its own, on another
     volume than the events): the file of events then gets hourly seals (`docs/privacy.md` «Seals and the
     check»);
   - a rule of a monitoring system that looks for `privacy_log_mismatch` looks for `log_mismatch` too: it
     covers every log;
   - after the update run `aldapctl log verify` once: it shows every log with its number of records.

   **An update from a version before 0.105.0:**
   - a program that reads the texts of data requests (`note`, `comment`, `answer`) from the list
     `GET /v1/privacy/requests` reads them from `GET /v1/privacy/requests/{id}`: each reading is an entry
     of the log of actions with personal data;
   - Insigno remembers the logins of people from this version on. Refused sign-ins under a login changed
     before the update belong to nobody and leave the history with its term
     (`privacy.signin_history_days`).

   **An update from a version before 0.106.0:**
   - an application that knows no cipher suite newer than AES-CBC no longer connects. After the update look
     for `TLS refused` in the log of Insigno: the line names the application and the address. Set
     `tls.legacy_ciphers = true` in its section `[profile.<name>]`, and `legacy_ciphers = true` in `[tls]`
     only for such a client of the API (`docs/config.md`). The connections to the directory need nothing;
   - in your Compose file give the networks `panel` and `users` the lines `driver_opts` and the services
     `admin` and `portal` the line `dns` of the new example. `docker compose up -d` makes these networks
     anew by itself. With rootless Podman read `docs/podman.md` «The pages under Podman» first;
   - when the user page opens from the internet, set the two firewall rules of `docs/web.md` «Outgoing
     connections»;
   - a reverse proxy that is a container in one of these networks gets a network of its own as well, or it
     cannot renew its certificates;
   - after the update look at «Overview»: «Not limited» beside a web container means that the Linux kernel
     of the server is older than 6.7 or has no Landlock (`docs/web.md` «Outgoing connections»).

   **An update from a version before 0.117.0** in `vault`, `standalone`, and `proxy` with 2FA of people:
   - whoever gets data of people needs a place: `data_location = "own"` or the code of a country in every
     `[profile.<name>]` with `mode = "proxy"`, in `[events.stdout]`, `[events.syslog]` and `[[events.webhook]]` that
     are on, and in every `[[api.token]]` with a scope besides `status:read` (`docs/privacy.md` «Recipients and
     countries»). Without it nobody signs in to the application, no event is sent and the token answers `403`;
   - an application created in the admin panel is closed after the update until its place is set, in its form or with
     `aldapctl app set <name> --data-location own`. Set it right after step 6;
   - the old version refuses the new keys: add them right before the restart.

   **An update from a version before 0.118.0:**
   - set `controller_address` and `contact` in `[privacy]`: without them no version of the notice is published. The
     version published before stays in force and people sign in as before;
   - publish the next version: everyone reads it at the next sign-in to the user page. Print it for the people who
     cannot sign in there (`docs/legal.md` «The contact and the printed notice»).

5. Check the changed configuration with the command of step 3 until no error is left but those of applications
   created in the admin panel: their place is set after the restart. Without such applications the exit code is 0.
6. Restart:

   ```sh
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
