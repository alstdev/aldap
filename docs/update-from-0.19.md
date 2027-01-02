# Update from 0.19.3

0.19.3 is the only version an update is supported and tested from. From an older version, update to
0.19.3 first. Follow the steps in their order, and everybody who signed in before still signs in, and
nobody gets access they did not have. What changes is known before the restart.

Plan about an hour. The service is down for the restart only, usually less than a minute. Do it when few
people work: after the restart each administrator needs a new link for the admin panel.

The commands are for the example `vault.yml` in `/opt/aldap/run` ([install.md](install.md)). The names of
other examples differ in the file name only. For Podman see «Podman with Quadlet» below.

## What changes

Go through the table before the update. Each row says what happens when its step is left out.

### Sign-in

| What changes | Without the step | The step |
|---|---|---|
| Whoever gets data of people needs a place | nobody signs in to the application, no event is sent, the API token answers `403` | `data_location` in every application, receiver of events and token, step 4 |
| Only the people an application serves sign in to it (`require_membership`) | an account outside `bases` and `filter` of an application with `auth = "upstream"`, which signed in with the directory password before, is refused | write the key for each such application: `true`, or `false` when these sign-ins are needed, step 4 |
| With `[store]`, whoever is not under `base_dn` of a connected directory or in `bases` of the application does not sign in, by `user@domain` either | a person of another domain of the forest or of a trusted domain, whose name the directory accepted before, is refused with the reason `unknown_account` | connect that domain with an `[[upstream]]` and an application of its own, step 4 |
| A value in the configuration file is stronger than the one in the admin panel; 0.19.3 did the opposite | the end of a transition period, the password rules, the lifetime of links, the name of the organization and the contacts go back to the values of the file. When the date of the file is the earlier one, people without an Insigno password are refused | copy the values of the admin panel into the file, step 2 |
| The admin panel has a password of its own, and takes only an authenticator app connected with a link of the admin panel | administrators from the directory do not sign in to the admin panel | check the sign-in of the emergency administrator in step 1; give each administrator a link in step 7 |
| One authenticator app for an account, in the admin panel and on the user page | an administrator who signed in to the user page with a password only is asked for a 2FA code there too | tell the administrators: the code is the one of the admin panel |
| A 2FA code works while the app shows it, 30 seconds | codes of a phone or a server with a wrong clock are refused | `timedatectl` shows `System clock synchronized: yes`; phones keep the automatic time. Where that is impossible: `[totp] tolerance = 1` |
| A copy of the directory made by the older version is not used | until the first sync the applications answer `unavailable` | update while the directory answers; compare the number of accounts in step 6 |
| While the directory refuses the service account, nobody signs in | an expired password of the service account stops also the sign-ins with Insigno passwords | watch the term of that password, or set `[directory] on_service_refusal = "use_copy"` ([vault.md](vault.md) «Refusal of the service account») |
| A form from a trusted proxy without `X-Forwarded-For` is refused | behind such a proxy nobody signs in to the pages | let the proxy send the header ([web.md](web.md) «Address of the browser»); name the proxies in `trusted_proxies` one by one: a network wider than `/8` stops the start |
| The admin panel needs JavaScript and a browser that can keep a key | the sign-in page says that the browser does not fit | use a current browser |
| An application that knows only AES-CBC in TLS no longer connects | the log has `TLS refused` with the application and the address | `legacy_ciphers = true` in `[profile.<name>.tls]` of that application until it is replaced |
| `ratelimit.ip.max_failures` counts different accounts, not attempts | a low value of the file locks the address of an application server sooner than needed | take the key out of the file (100 by default), or set a number of different accounts |

### What applications and systems see

| What changes | Without the step | The step |
|---|---|---|
| Accounts disabled in the directory are not in the copy | an application with `cache.mode = "replica"` no longer finds them | none when that is fine; otherwise `include_disabled = true` in the application. They cannot sign in either way |
| With a store, events do not go to the standard output | the system that collects the log of the container gets no events | a table `[events.stdout]` or `[events.syslog]` with `data_location`, step 4 |
| Events and notifications leave the server encrypted | `http://`, `tls = "none"` and syslog over `udp` or `tcp` to another host stop the start | use TLS, or `allow_plaintext = true` in that table |
| A request with an unknown critical control gets the code 12 | an application that marks such a control as critical gets a refusal instead of an answer | turn the control off in the application |
| A DN of a user names one person | where several people have one value of `rdn_attr`, their DNs get an identifier | set `rdn_attr` to an attribute that does not repeat, and update the DNs the application keeps |
| `GET /v1/events?since=<number>` is refused with `400`: `since` is a time now | a system that reads the events by their number gets nothing | `after=<number>` instead; 0.19.3 does not know it, so change the system together with the update |
| Refused requests to the API are the event `api_denied` | a rule that looks for `api_call` with `401` or `403` finds nothing | change the rule |
| The subject of notifications begins with `[Insigno]` | mail rules that look for `[ALDAP]` find nothing | change the rules |
| An operator does not block or unblock an account with a role in the admin panel, and does not remove a block made in 0.19.3; an API token with `locks:write` does not either | such a request is refused | the role `admin` does it |
| `aldapctl tui` is gone | a script or habit that starts it gets an error | use the admin panel or the other commands of `aldapctl` |
| `Strict-Transport-Security` covers the names below the page | a system without HTTPS below the name of a page no longer opens, in browsers that opened the page, for up to a year | `hsts_include_subdomains = false` in the `web.toml` of that page **before** the restart ([web.md](web.md) «HTTPS for the names below the page») |

### Data and files

| What changes | Without the step | The step |
|---|---|---|
| Whoever lost access is deleted from Insigno after 30 days | people on a long leave, disabled in the directory for that time, lose the Insigno password and 2FA | `[privacy] grace_days`, up to 90 |
| The events are kept in the store for 365 days | the store grows ([limitations.md](limitations.md)) | look at the free space of the disk; `[privacy] signin_history_days` shortens the term |
| A new password needs no upper-case letter, lower-case letter, digit and symbol, and must not contain a word of the organization | where the rules require the kinds of characters, new passwords without them are accepted | `require_upper`, `require_lower`, `require_digit`, `require_symbol = true` in `[vault.policy]`. Passwords in use are not checked again |
| Files of the configuration are regular files of a bounded size, and `server.include` takes files only from the directory of the configuration file | a certificate file over 4 MiB, a pipe or a file from elsewhere stops the start with its name | move or replace the file |
| Each line of the file of `[events.file]` has the hash of the one before | after `logrotate` the check of the logs reports a break | take the file out of `logrotate`; set `max_size_mb` and `max_files` |
| A person is known by the identifier of the entry alone: `objectGUID` in Active Directory, `entryUUID` in a directory with `kind = "generic"`; `id_attribute` is removed | Insigno does not start while the file has `id_attribute`. A store with records of people of a directory with `kind = "generic"` does not open together with such a directory | take `id_attribute` out of the file. For a directory with `kind = "generic"` set up a new store and send the people links to set a password ([vault.md](vault.md) «Creating the store»). Nothing changes for Active Directory |
| An account whose name belonged to another entry of the directory waits for a decision, when that entry had a block, 2FA or an Insigno password here | somebody whose entry was deleted and created again signs in nowhere until the decision, with a right password too. At the first start only those wait whose name stands in a block of an entry that is gone | decide on «Waiting for a decision» in the admin panel or with `aldapctl user admit`, step 6 ([vault.md](vault.md) «A name of another account»). People whose entry was deleted before the update are known only by their block: 0.19.3 kept no names |
| The service account has to read the identifier of every person | whoever has none the service account can read does not sign in | Active Directory gives `objectGUID` to every account that reads the entry. For another directory `aldap check --online` of the new version tells it (the row `identifier`) |
| Two `[[upstream]]` entries of one directory are one directory only when they name a server in common | with two entries of one domain and different servers nobody whom both read signs in: the same identifier stands in two places | name one common server in `servers` of both entries; `aldap check` warns about the same `base_dn` without one |
| The store gets a new schema | 0.19.3 does not open the store any more | the copy of step 3: a return is possible only from it |

## Step 1. Check what the update depends on

- **The emergency administrator signs in to the admin panel now.** After the update this is the only
  account that does, until the others get their links. Without a working one stop here and create it
  ([web.md](web.md) «Running in containers»).
- The directory answers, and the numbers of accounts are known. Write them down for step 6:

  ```sh
  cd /opt/aldap/run
  docker compose -f vault.yml exec aldap aldapctl status
  ```

- The time of the server is exact: `timedatectl`.

## Step 2. Copy the values of the admin panel into the file

0.19.3 preferred what was saved in the admin panel. Open «Settings» and «Applications» of the admin panel of
0.19.3 and compare them with `vault/aldap/aldap.toml`. Where they differ, write the value of the
admin panel into the file:

| In the admin panel | In the file |
|---|---|
| Password policy | `[vault.policy]` |
| One-time links | `[vault.link] ttl` |
| Password generator | `[vault.generator]` |
| Password page | `[web.portal] org_name`, `support_contacts`, `terms_url` |
| End of the transition period | `transition_until` in `[profile.<name>]` |

- A value that is only in the admin panel stays in force. Nothing has to be written for it.
- The last day «1 Jun 2027» in the admin panel is `transition_until = "2027-06-01T23:59:59Z"` in the file. `Z`
  is right when the container has no time zone of its own; otherwise write its offset, such as `+03:00`.
- `aldap check` cannot make this comparison: 0.19.3 keeps the socket in the memory of its container.

Both places now say the same, so 0.19.3 goes on as before.

## Step 3. Save the state before the update

🔐 The folder `before-update` gets the passwords of the service accounts and both halves of the key of the
store. Only root reads it. Keep it until the update has proved itself.

```sh
cd /opt/aldap/run
sudo mkdir -m 0700 before-update
docker compose -f vault.yml exec aldap aldapctl store backup --out /var/lib/aldap/backup.tar --force
sudo docker compose -f vault.yml cp aldap:/var/lib/aldap/backup.tar before-update/store.tar
sudo cp -a vault.yml vault before-update/
sudo sh -c '[ ! -e .env ] || cp -a .env before-update/'
sudo tar -tf before-update/store.tar
```

The last command lists `vault.db` and `replica.db`. Without `vault.db` the copy is not complete: stop here.

Do not remove the images of 0.19.3: a return needs them.

## Step 4. Write the new settings

Unpack and build the new version beside the old one ([install.md](install.md) «First installation», the
commands up to `build.sh`).

**In `vault/aldap/aldap.toml`:**

```toml
# every application: where it keeps the data of people. "own" is a server of the
# organization, otherwise the code of the country, for example "DE"
[profile.app]
data_location = "own"

# every application with auth = "upstream"
[profile.mail.user_bind]
require_membership = true     # false: everybody whose password the directory accepts signs in

# every token with a scope besides status:read
[[api.token]]
data_location = "own"

# scheduled copies of the store and the seals of the logs, into the new volumes
[store.backup]
dir = "/var/backups/aldap"

[privacy]
seal_dir = "/var/lib/aldap-seals"
```

Add the lines to the tables that are in the file already: a table written twice is an error. `[[events.webhook]]`,
`[events.syslog]` and `[events.stdout]` need `data_location` too ([privacy.md](privacy.md) «Recipients and
countries»).

0.19.3 does not know these keys. It goes on with the settings it has read, but would not start again with this
file, so do steps 4–6 without a break.

**In `vault.yml`** carry over what the new example has. Compare them:

```sh
diff /opt/aldap/src/<new>/*/deploy/compose/vault.yml vault.yml
```

- service `aldap`: `stop_grace_period: 60s`; the line `/run/aldap` leaves `tmpfs`; three volumes more:
  `aldap-run:/run/aldap`, `aldap-backups:/var/backups/aldap`, `aldap-seals:/var/lib/aldap-seals`;
- services `admin` and `portal`: `dns: ["127.0.0.1"]`;
- networks `panel` and `users`: the lines of `driver_opts`;
- the end of the file: the volumes `aldap-run`, `aldap-backups` and `aldap-seals`.

A reverse proxy that is a container in the network `panel` or `users` needs a network of its own as well
([web.md](web.md) «Outgoing connections»).

## Step 5. Check the new settings

0.19.3 still runs. The check changes nothing:

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --volumes-from "$(docker compose -f vault.yml ps -q aldap)" \
  -e ALDAP_CONFIG=/etc/aldap/aldap.toml \
  --entrypoint /usr/local/bin/aldap aldap/aldap:v<new> check
```

- `ERROR` names a key to correct. Go on only with `0 errors`.
- `WARN` about `require_membership` names the applications where the key is not written.
- `WARN` «the recipients of data set in the admin panel were not checked» is expected here: see step 2.

## Step 6. Restart and compare

🟠 From here on the store has the new schema. The way back is the copy of step 3.

```sh
printf 'ALDAP_IMAGE=aldap/aldap:v<new>\nALDAP_WEB_IMAGE=aldap/aldap-web:v<new>\n' | sudo tee .env
docker compose -f vault.yml up -d --wait
docker compose -f vault.yml exec aldap aldapctl status
docker compose -f vault.yml exec aldap aldap check
docker compose -f vault.yml exec aldap aldapctl console values
```

- `status`: the version is the new one, the directory is `up`, and each copy has the number of accounts of step 1.
  A copy has fewer by the accounts disabled in the directory. «Many accounts disappeared after a change of
  settings» among the alerts says that the settings of step 4 narrowed what an application reads: compare its
  `bases` and `filter` with the former ones.
- «Accounts wait for a decision» among the alerts: `aldapctl user held` shows them with what is kept of the
  earlier account.
- `check`: `0 errors`. Now it also compares the file with the admin panel: «set in two places» names the keys
  whose values differ.
- `console values`: `no` in the column `APPLIES` beside a value means that the file decides.

Then sign in to one application of each kind: with an Insigno password, with a directory password in the
transition period, and to an application with `auth = "upstream"`.

The core and the web containers are always updated together.

## Step 7. Give the administrators access

1. Sign in to the admin panel as the emergency administrator.
2. «Administrators» → the link for each administrator from the directory.
3. The administrator opens the link, sets the password of the admin panel and types a code of the authenticator
   app connected before. That app stays.

From the server the same link is made by:

```sh
docker compose -f vault.yml exec aldap aldapctl admin link <account>
```

🔐 The link lets its holder set the password of an administrator. Hand it over in person or through a channel
only that person reads.

## After the update

- «Overview» shows what needs attention: values set in two places, the address of a proxy instead of people's
  addresses, «Not limited» beside a web container ([web.md](web.md) «Outgoing connections»).
- When the user page opens from the internet, set the two firewall rules of [web.md](web.md) «Outgoing connections».
- `aldapctl log verify` shows every log with its number of records.
- «Personal data» → «Compliance» lists what the law asks for and is not set: the address of the organization and
  a contact (`controller_address`, `contact` in `[privacy]`), then the first version of the notice. Until it is
  published, people sign in without reading anything; after that everybody reads it once on the user page
  ([legal.md](legal.md)).
- A technical login (`client_bind`) with a password shorter than 20 characters is named by `aldap check`: give it
  a longer random one.

## Return to 0.19.3

🔶📦🔶 **Everything done after step 3 is lost:** passwords and authenticator apps set since then, blocks,
settings of the admin panel. 🔴 The commands overwrite the store of the new version, so its copy is taken first.

```sh
cd /opt/aldap/run
docker compose -f vault.yml exec aldap aldapctl store backup --out /var/lib/aldap/after.tar --force
sudo mkdir -m 0700 after-update
sudo docker compose -f vault.yml cp aldap:/var/lib/aldap/after.tar after-update/store.tar
sudo cp -a vault.yml vault .env after-update/
docker compose -f vault.yml down
```

Put back the files and create the container of 0.19.3 without starting it:

```sh
sudo cp -a before-update/vault.yml before-update/vault .
printf 'ALDAP_IMAGE=aldap/aldap:v0.19.3\nALDAP_WEB_IMAGE=aldap/aldap-web:v0.19.3\n' | sudo tee .env
docker compose -f vault.yml create
```

Put back the store and start:

```sh
sudo mkdir -m 0700 before-update/store
sudo tar -xf before-update/store.tar -C before-update/store
sudo chown 65532:65532 before-update/store/vault.db before-update/store/replica.db
sudo docker compose -f vault.yml cp -a before-update/store/vault.db aldap:/var/lib/aldap/store/vault.db
sudo docker compose -f vault.yml cp -a before-update/store/replica.db aldap:/var/lib/aldap/store/replica.db
docker compose -f vault.yml up -d --wait
docker compose -f vault.yml exec aldap aldapctl status
```

`docker compose down` without `-v` keeps the volumes. Never add `-v`: it deletes the store.

When you update again later, start from step 1. Before step 6 move the file `aldap-privacy-log.seals` out of the
volume `aldap-seals`: its seals belong to the logs made after the first update ([privacy.md](privacy.md) «Seals and
the check»).

## Podman with Quadlet

The steps are the same. What differs:

- `docker compose -f vault.yml exec aldap` is `podman exec aldap`, and the configuration is in
  `~/.config/aldap`.
- **Step 3.** Save `~/.config/aldap`, `~/.config/containers/systemd/aldap.container` and the store:

  ```sh
  mkdir -m 0700 ~/before-update
  podman exec aldap aldapctl store backup --out /var/lib/aldap/backup.tar --force
  podman cp aldap:/var/lib/aldap/backup.tar ~/before-update/store.tar
  cp -a ~/.config/aldap ~/.config/containers/systemd/aldap.container ~/before-update/
  ```

  The secrets are in the storage of Podman. Keep the halves of the key where they were kept until now.
- **Step 4.** In `aldap.container`: `Tmpfs=/run/aldap:rw,size=8m,mode=0700,U`, `--stop-timeout=60`,
  `TimeoutStopSec=65`, the two lines of limits (`PodmanArgs=--memory=1g …`, `Environment=GOMEMLIMIT=768MiB`),
  and for the copies and the seals:

  ```ini
  Volume=aldap-backups:/var/backups/aldap:U,Z
  Volume=aldap-seals:/var/lib/aldap-seals:U,Z
  ```

- **Step 5.**

  ```sh
  podman run --rm --network none --read-only --cap-drop ALL --volumes-from aldap \
    --user 65532:65532 -e ALDAP_CONFIG=/etc/aldap/aldap.toml \
    --entrypoint /usr/local/bin/aldap localhost/aldap/aldap:v<new> check
  ```

- **Step 6.** `Image=localhost/aldap/aldap:v<new>` in the unit, then:

  ```sh
  systemctl --user daemon-reload
  systemctl --user restart aldap.service
  ```

- **The return.** Everything done after step 3 is lost, as above. Save the state of the new version, put back the
  unit and the configuration, and then the store, into a container that does not run:

  ```sh
  mkdir -m 0700 ~/after-update
  podman exec aldap aldapctl store backup --out /var/lib/aldap/after.tar --force
  podman cp aldap:/var/lib/aldap/after.tar ~/after-update/store.tar
  cp -a ~/.config/aldap ~/.config/containers/systemd/aldap.container ~/after-update/
  systemctl --user stop aldap.service
  cp -a ~/before-update/aldap/. ~/.config/aldap/
  cp -a ~/before-update/aldap.container ~/.config/containers/systemd/
  mkdir -m 0700 ~/before-update/store
  tar -xf ~/before-update/store.tar -C ~/before-update/store
  podman create --name aldap-restore -v aldap-state:/var/lib/aldap localhost/aldap/aldap:v0.19.3
  podman cp ~/before-update/store/vault.db aldap-restore:/var/lib/aldap/store/vault.db
  podman cp ~/before-update/store/replica.db aldap-restore:/var/lib/aldap/store/replica.db
  podman rm aldap-restore
  systemctl --user daemon-reload
  systemctl --user start aldap.service
  podman exec aldap aldapctl status
  ```

  The unit of 0.19.3 names its image `localhost/aldap/aldap:latest`. Write `v0.19.3` there before the start:
  `latest` is the version built last.
