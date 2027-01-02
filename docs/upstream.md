# internal/upstream — pool, health, failover (Stage 3)

Implements SPEC §5.2 and the `[upstream.<name>]` table (§3.4). One
`upstream.Upstream` serves one table; the daemon creates one per name.

## API

| Call | Purpose |
|---|---|
| `New(name, *config.Upstream, bindPassword, Options)` | Parses the server URLs, builds the TLS configuration (`tls_ca_file`, `tls_server_name`, `tls_insecure_skip_verify`) and one service pool plus one bind-only pool per server. |
| `Start(ctx)` | Launches a health loop per server and, with `audit_service_account`, the service-account audit. Non-blocking. |
| `Search(ctx, SearchRequest)` | Paged search (control `1.2.840.113556.1.4.319`, `page_size` per page) with failover; entries de-duplicated per page order; `SizeLimit` honoured and the paging cursor abandoned. |
| `RootDSE(ctx, attrs...)` | Root DSE of the first available server. |
| `UserBind(ctx, name, password)` | Simple bind on the bind-only pool; `*BindError` with the `bind_fail` reason on credential failures, `ErrUnavailable` on transport failures. |
| `AuditServiceAccount(ctx)` | Administrative groups the service account is a (transitive, `kind = ad`) member of. |
| `Check(ctx, bases)` | Probes for `aldap check --online`: connect, service bind, root DSE, every base, audit. |
| `Status()`, `Healthy()` | Per-server state, streaks, last error, p50/p95 latency, pool counters. |
| `Close()` | Stops loops and closes pooled connections. |

Options: `Logger` (`slog`), `Events` (`EventSink`), `Now`.

## Server state machine

Each server is `unknown`, `up`, `down` or `refused` with consecutive
success/failure counters (SPEC §5.2, §32.4):

- `unknown → up` on the first success (no event);
- `up → down` after `failover.fail_threshold` consecutive failures → `upstream_down` (`high`, `{server, reason, consecutive, state: down, class}`), idle pooled connections are dropped;
- `down → up` after `failover.recover_threshold` consecutive successes → `upstream_up` (`medium`, `{server, reason: recovered, consecutive}`);
- any state `→ refused` at once when the server answers the bind of the service account with anything but success → `upstream_down` (`state: refused`, `class`, `reason_code`, `ad_data`), pooled connections are dropped;
- `refused → up` on the first success, `upstream_up`.

`class` is the cause of the last failure: `dns`, `connect_refused`,
`timeout`, `connect`, `tls` (the server cannot be reached), `service_bind`,
`stronger_auth` (the server answered and refused the service account) or
`error`. `GET /v1/upstreams` shows it as `cause` (`class`, `reason_code`,
`ad_data`) for a server that is not `up`.

## Check of the service account

With `audit_service_account` a `kind = "ad"` directory is asked on start whether the service account
is in Domain Admins, Enterprise Admins, Administrators or Account Operators: directly, through other
groups, or as its primary group (`primaryGroupID`), which the directory does not list in `member`.
The groups are found by their well-known SIDs in the whole domain, so their names, their language and
`base_dn` do not matter. The result is one of:

- «service account audit passed» (INFO);
- a WARN and `insecure_config{what = service_account_admin}` with the groups;
- «service account not checked» (WARN) with the reason: the account cannot read its own `objectSid`
  and `primaryGroupID` or its primary group, or the directory did not answer 30 times. Check the
  groups by hand;
- «service account not checked» (INFO) for `kind = "generic"`: which groups are administrative there
  is not known.

`aldap check --online` shows the same in the row `audit`. Membership of Enterprise Admins in another
domain of the forest shows through Administrators of the own domain, where that group is a member by
default.

## The identifier of a person

Where Insigno keeps records (`vault`, and `proxy` with `[store]`), it knows a person by the identifier the
directory gave the entry: `objectGUID` with `kind = "ad"`, `entryUUID` (RFC 4530) with `kind = "generic"`
([vault.md](vault.md) «Record keys»). The service account has to be able to read it; whoever has none it
can read does not sign in. Check it before the start:

```
aldap check --online --config /etc/aldap/aldap.toml
```

The row `identifier` of each server names the base, how many people were read (the first ones found) and for how
many the identifier is missing. When nobody has one, the check fails.

| Directory | What the service account needs |
|---|---|
| Active Directory | nothing more: whoever reads an entry sees its `objectGUID` |
| OpenLDAP | every entry has `entryUUID`. A rule that lists attributes needs it in the list: `access to attrs=entry,children,objectClass,uid,cn,mail,member,entryUUID by dn.exact="<service account>" read`. A rule `access to *` covers it |
| 389 Directory Server | the plugin `entryuuid` has to be on: `dsconf <instance> plugin entryuuid status`. An ACI that lists attributes needs it in the list: `(targetattr="objectClass \|\| uid \|\| cn \|\| mail \|\| member \|\| entryUUID")`; `targetattr="*"` covers it. Entries made while the plugin was off have no identifier: `dsconf <instance> plugin entryuuid fixup <base>` creates it |
| FreeIPA | built on 389 Directory Server; not tried with Insigno. `nsUniqueId` and `ipaUniqueID` do not replace `entryUUID`. Run the check first, then the steps below |

The rights were tried on OpenLDAP 2.6 and 389 Directory Server 3.1. On both an entry keeps its `entryUUID` when
it is renamed and moved.

On FreeIPA, or another directory that is not in the table, try this with a test account before people sign in:

1. `aldap check --online`: the row `identifier` is `OK` and counts the people you expect.
2. Read one entry as the service account and note its `entryUUID`:
   `ldapsearch -H <server> -D "<service account>" -W -b "<base>" "(uid=<login>)" entryUUID`.
3. Rename the entry, then move it to another unit, and read it again each time: the value is the same.
4. Delete the entry and create it with the same login: the value is another one.
5. Sign in to an application with the test account: once with the right password, once with a wrong one.

When any step gives something else, do not connect the directory with `[store]`.

A directory without `entryUUID` cannot be connected with `[store]`. `proxy` without `[store]` keeps nothing
about people and needs no identifier.

## Refusal of the service account (SPEC §32.4)

A refusal by any server refuses the whole upstream: searches, user binds,
the root DSE and the audit return `ErrServiceRefused` without a request to
the directory, and `Refused()` is true. The virtual directory answers
`unavailable` with `bind_fail{reason = service_refused}` and the admin panel and
the user page refuse directory sign-in, unless `on_service_refusal =
"use_copy"` lets people sign in from the copy (`docs/vault.md`). A server
that cannot be reached is not a refusal: the other servers serve as before.

The credential codes (result 49 with AD data `52e`, `525`, `532`, `533`,
`701`, `773`, `775`, or with no AD data) also suspend the binds of the
service account: no health check, request or pool dial binds it again, so
the directory does not count failed binds against it and lock it. The first
suspension sends `upstream_service_bind_suspended` (`high`, `{server,
reason_code, ad_data}`); metric `aldap_upstream_service_refused{upstream,
server}` is 1 while a server refuses. Binds resume after a reload (a changed
secret or configuration builds a new upstream) or `Resume()`. Any other
refusal (530, 531, `strongerAuthRequired`, `busy`, `unavailable`) keeps
being checked and clears on the first successful bind.

`aldap check --online` binds the service account once per server and stops
at the first credential refusal: later servers get the row "not tried", the
refusing server gets its root DSE read anonymously, the bases and the audit
are not read.

A failure is a transport problem only: dial, TLS, StartTLS, a service bind
without an answer, network errors, timeouts, `serverDown`/`unavailable`/`busy`
of a search, closed connections. LDAP results of a search such as
`noSuchObject` or `sizeLimitExceeded` mean the server answered and count as
successes. Any answer other than success to the bind of the service account
is a refusal (below), not a failure.

Health checks run every `health_interval` on a fresh connection
(`health_check = rootdse | bind | search`) and immediately after any
operation failure. Idle connections older than `pool.max_idle` are closed
by the health loop.

## Server selection

Down servers are never tried. `failover.strategy = primary` with
`prefer_primary = true` (default) walks the list in order; with
`prefer_primary = false` the server that answered last stays first until
it fails. `roundrobin` rotates the up servers. Servers still `unknown`
come after the up ones. A transport failure of a search or a service
operation moves to the next candidate. A user bind moves on only while its
password has not been sent (no connection, a connection closed before the
request): one sign-in sends the password to one server at most. A lost
answer after that (a closed connection, `timeouts.bind`) ends the bind with
`ErrNoAnswer`, which the directory counter counts (SPEC §38.1); `busy` and
`unavailable` end it too and are not counted, and a credential failure is
never retried elsewhere. With no candidate left the caller gets
`ErrUnavailable`.

## Filters sent upstream

`SerializeFilter` runs `ldapfilter.Simplify` first. RFC 4526 absolute
filters are never sent: absolute false (also when produced by a nested
`(|)`) yields `ErrAbsoluteFalse` and `Search` returns an empty result
without a query; absolute true (also nested) becomes `(objectClass=*)`.

## Bind diagnostics (SPEC §4.3)

`ClassifyBindError` maps `AcceptSecurityContext error, data NNN`:

| data | reason |
|---|---|
| 525 | `unknown_account` |
| 52e, unknown code, no code | `invalid_password` |
| 530, 531, 533 | `disabled` |
| 532, 701 | `expired` |
| 773 | `must_change` |
| 775 | `locked_in_ad` (event level `medium`) |

The client receives `invalidCredentials`; the reason goes to the `bind_fail`
event only. `BindError.Error()` never contains the password or the raw
diagnostic.

Any other refusal of the server is a `*BindError` with `upstream_error`,
not retried on another server and not counted against the server; its
`Error()` names the LDAP result. `DirectoryFault` reports the refusals that
concern the connection or the server, not the account (`protocolError`,
`authMethodNotSupported`, `strongerAuthRequired`, `confidentialityRequired`):
the client gets `unavailable`, as for a server that is down. The others keep
`invalidCredentials`: directories answer the state or the existence of an
account with them before the password is checked (389 Directory Server:
`unwillingToPerform`, `constraintViolation`, `noSuchObject` of PAM
pass-through).

## Versions of Active Directory

The oldest supported domain controller runs Windows Server 2012 R2 (SPEC §43.4). Older ones are neither
tested nor supported. Such a controller may offer AES-CBC cipher suites only; `aldap check --online` names
the suite of every server.

## Transport

- `ldap://` plain, `ldap://` + `starttls = true`, `ldaps://`. Default ports 389/636.
- With `starttls = true` every StartTLS failure (refused or handshake) fails
  the connection; there is no clear-text fallback (see `docs/DECISIONS.md`).
- Referrals are never followed: search references are dropped and counted
  in `Result.Referrals`; a `referral` result code becomes `ErrReferral`.
- The bind-only pool never executes searches; a reused connection is
  re-authenticated by the next bind (RFC 4511 §4.2.1).

## Events

Before the event bus exists (Stage 6) the package emits `upstream.Event`
(`Kind`, `Level`, `Upstream`, `Server`, `Data`) to the consumer-side
`EventSink`. Kinds: `upstream_down`, `upstream_up`,
`upstream_service_bind_suspended`, `insecure_config`
(`what = tls_insecure_skip_verify | service_account_admin`).

## Tests

- Unit tests use fake connections (`fake_test.go`): pool, state machine,
  paging, failover, strategies, bind reasons, health kinds, audit, check.
- Integration tests (`-tags integration`) run against two `internal/testdir`
  servers sharing one directory: failover and return to primary, paged
  search in two pages, bind reason mapping, ldaps/StartTLS, audit and
  `aldap check --online`.

# internal/testdir — in-memory AD-like directory

Built on `gldap` (own mux, not `gldap/testdirectory`): `Start(tb, opts...)`
returns a server on `127.0.0.1`; `StartFixture` loads `testdata/ad.ldif`
(25 users: 3 disabled, 1 locked, 1 must-change; 6 computers; `Staff ⊃
Managers ⊃ Directors`, `Contractors`; admin groups; `svc-aldap` read-only
and `svc-admin` privileged service accounts; passwords
`<sAMAccountName>-pass`).

Features: RFC 4515 filters evaluated with `internal/ldapfilter` (case-insensitive
equality, DN equality for DN-syntax attributes, `objectCategory=person`
shorthand, substrings, ordering, bit rules 803/804, `LDAP_MATCHING_RULE_IN_CHAIN`
over `member`/`memberOf`), scopes, size limit, paged results (cookie =
offset, `WithMaxPageSize`), root DSE, simple bind by DN / UPN /
`DOMAIN\sam` / sAMAccountName with AD diagnostics (`525/52e/533/775/701/773`,
`WithADBindCodes(false)` for generic servers), unbound searches refused
(`WithAnonymousSearch` to allow), StartTLS (`WithoutStartTLS` to refuse),
ldaps (`WithTLS`, `CAFile(tb)`, `ClientTLS()`), read-only (add/modify/delete →
`insufficientAccessRights`), passwords never returned.

Hooks: `Calls()`/`ResetCalls()` (connections, binds, searches, root DSE
reads), `SetDelay(d)`, `Kill()`/`Restart()` (front listener and all client
connections closed, same port on restart), `WithDirectory(dir)` to share
one store between two servers, `Dir.Upsert` to mutate entries.
