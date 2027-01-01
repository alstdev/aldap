# Trusted system

SPEC §36.3, §36.7. A trusted system is any system of the organization that shows people their own
requests to confirm a sign-in and passes their answers to Insigno over the API: a messenger, a telephone
exchange, a help desk portal. Insigno does not depend on it: without it people answer on the user page.

Why connect one: an application waits for an answer 30 seconds, and a person who does not have the user page
open learns of the request too late. A system that only tells people about requests is useful too: it
needs fewer rights.

The settings of an application that asks people are in [vault.md](vault.md), «Confirmation of sign-ins
by the person»; the calls are in [api.md](api.md) and [openapi.yaml](openapi.yaml).

## Requirements

The core checks what it can: the token, the address, the application and the person. The rest is up to
the system. Do not connect one that does not meet all of these:

1. **The person answers from a device with a key**: a key of the device behind a PIN, a passkey or the
   like, not only with a password. Whoever has the password of the person must not be able to answer.
2. **The link between a person in the system and the account in Insigno is set by the administrator or by
   a code** (`identify_by = "pairing"`), never by the person at will.
3. **The person sees the application, the address and the time** and has three answers: «Yes», «No» and
   «This was not me».
4. **Every request is answered separately**: no «confirm all», no automatic «yes», no answer of an
   administrator of the system in place of the person.
5. **Through services outside the organization goes only «there is a request»**, without the application,
   the address or the name. This holds for push services of phones and for mail too.
6. **HTTPS only, with a check of the certificate of Insigno.** The token has only the scopes the system
   needs, works only from its addresses and is kept in a secret file.
7. **No answer is sent to a request whose time is over**, and the system keeps its own journal of answers,
   without secrets.

## What the system must know beforehand

| What | Where from |
|---|---|
| The address of the API | `api.listen`; HTTPS with `[api.tls]` |
| The certificate to check it against | `ca.crt` in `tls.ca_dir` with `api.tls.builtin = true`, else the authority that issued `api.tls.cert` |
| Its token | the file named in `token_file` of its `[[api.token]]` |
| Its name | `name` of that token; `approve_by` of an application names it as `api:<name>`, and people see it on the user page |
| How a person is named | `identify_by` of that token, below |
| What it may do | the scopes of the token; every request tells in `decide` whether the application takes the answer from this system |
| The kinds of requests | a sign-in that waits for an answer, and sign-in opened ahead (`approve_mode = "ahead"`) |
| How long a request waits | `expires` of the request: `approve_timeout` of the application, from 10 seconds to 5 minutes |

## Settings

```toml
[api]
enabled = true
listen = "0.0.0.0:8636"
[api.tls]
builtin = true

[[api.token]]
name = "Messenger"                       # people see this name on the user page
token_file = "/run/secrets/messenger-token"
data_location = "own"                    # where the system keeps the data: "own" or the code of a country
scopes = ["approvals:read", "approvals:decide"]
allow_cidrs = ["192.0.2.10/32"]          # required: the addresses of the system
identify_by = "pairing"
fields = []                              # what a request tells besides: login, name, mail

[profile.chat]
second_factor = "approve"
approve_by = ["portal", "api:Messenger"]
```

- `approvals:read` shows the requests, `approvals:decide` takes the answers. A system that only tells
  people needs the first one. Neither goes with `admin`: a system passes the answer of the person on, and an
  administrator does not answer for people.
- An application takes answers only from the places its `approve_by` names. `["api:Messenger"]` without
  `portal` means that the user page shows the request without buttons.
- Without `portal` nobody signs in to the application while the system does not work: leave `portal` in
  the list unless there is a reason not to.
- `approve_by`, `identify_by` and `fields` are critical keys: the admin panel changes them only with the
  permission of the server.

### How a person is named

| `identify_by` | `person` is | When |
|---|---|---|
| `id` (default) | the constant identifier of the account: `objectGUID`, the value of `id_attribute`, `entryUUID` of the own directory | the system is connected to the same directory |
| `pairing` | the same identifier, once the person has connected the system | the system does not know the directory |
| `login`, `mail` | the account name, the mail address | nothing else is possible: they change, and a former name may be given to somebody else, who then answers for the person. `aldap check` warns |

- The system gets only the requests of people it can name. An address or a name that two accounts share
  names nobody.
- A generic directory without `id_attribute` gives no constant identifier: `id` and `pairing` name nobody
  there, and `aldap check` says so.
- `objectGUID` is written as a UUID, `01234567-89ab-cdef-0123-456789abcdef`. The value of `id_attribute` is
  compared exactly, everything else without case.

### Connecting with a code

1. The person signs in to the user page with a 2FA code and presses «Connect» next to the system.
   Another 2FA code gives an 8-character code that works once, for this system only, for 10 minutes.
2. The person types it in the system, on the device they will answer from.
3. The system sends it: `POST /v1/pairings` with `{"code": "ABCD-2345"}`. The answer has `person`: the
   system keeps it next to its own record of the person.

The user page lists the connected systems, and the person disconnects each of them there. The connection
also ends with a reset of the 2FA and when the token leaves the configuration or changes `identify_by`:
the system then sees no requests of the person, and its answers are refused with `wrong_person`. It
should offer to connect again.

## Calls

| Call | Scope | What for |
|---|---|---|
| `GET /v1/approvals` | `approvals:read` | the requests that wait |
| `POST /v1/approvals/{id}/approve` | `approvals:decide` | «Yes» |
| `POST /v1/approvals/{id}/deny` | `approvals:decide` | «No», and with `"not_me": true` «This was not me» |
| `POST /v1/approval-windows` | `approvals:decide` | opens and closes sign-in ahead |
| `POST /v1/pairings` | `approvals:read` | the code of the user page |

The token goes in the header `Authorization: Bearer`.

### Example: request and answer

The system waits for requests with one call that is held up to 30 seconds:

```http
GET /v1/approvals?wait=30 HTTP/1.1
Host: aldap.example.org:8636
Authorization: Bearer <token>
If-None-Match: "5f0c0b6f7f1f4c7f9f1d2a3b4c5d6e7f"
```

`304 Not Modified` means that nothing changed; the system asks again at once. Without the header the call
answers as soon as there is a request. When a person signs in:

```http
HTTP/1.1 200 OK
Content-Type: application/json
ETag: "0a1b2c3d4e5f60718293a4b5c6d7e8f9"

[{"id": "6f1d2c3b4a5968778695a4b3c2d1e0f0",
  "person": "01234567-89ab-cdef-0123-456789abcdef",
  "profile": "chat", "title": "Chat",
  "client_ip": "198.51.100.7",
  "requested": "2026-12-22T09:15:00Z",
  "expires": "2026-12-22T09:15:30Z",
  "decide": true}]
```

The system shows the application, the address and the time on the device of the person. The person
confirms with the key of the device, and the system passes the answer on, before `expires`:

```http
POST /v1/approvals/6f1d2c3b4a5968778695a4b3c2d1e0f0/approve HTTP/1.1
Host: aldap.example.org:8636
Authorization: Bearer <token>
Content-Type: application/json

{"person": "01234567-89ab-cdef-0123-456789abcdef"}
```

```http
HTTP/1.1 204 No Content
```

The application lets the person in. «This was not me» is `POST /v1/approvals/{id}/deny` with
`{"person": "…", "not_me": true}`: the sign-in is refused, and the administrators are notified.

`person` in an answer is who has answered in the system, taken from its own record of the person and not
copied from the request. Insigno compares it with the account of the request: this is what protects against
a request shown to the wrong person.

`expires` follows the clock of the server of Insigno: the clocks of both must be right.

### Sign-in opened ahead

An application with `approve_mode = "ahead"` sends no requests. The person opens sign-in before signing
in, and the system passes it on: `POST /v1/approval-windows` with
`{"profile": "router", "person": "…", "open": true}`. The answer has `until`; `"open": false` closes it. While
sign-in is open, the password alone is enough. The list of the sign-ins that used it, and «This was not
me» about them, are on the user page only, whatever `approve_by` names: the system leads the person there.

### Refusals

| Answer | Means | The system |
|---|---|---|
| `401` | no token or a wrong one | checks the token |
| `403 insufficient_scope`, `403 forbidden_source` | the token lacks the scope; the address is not in `allow_cidrs` | tells the administrator |
| `403 application_refuses` | `approve_by` of the application does not name the system | does not offer to answer: `decide` was `false` |
| `403 wrong_person` | the person is not the one of the request, or is not known any more | shows the person nothing more of it, and offers to connect again with `pairing` |
| `403 invalid_code` | the code is unknown, used, expired or made for another system | asks for a new code |
| `404 not_found` | the request does not wait: answered elsewhere, over, canceled | takes the request away |
| `409 approvals_paused` | the requests of the person are stopped for a while | tells the person to try later |
| `409 no_pairing` | the token does not have `identify_by = "pairing"` | tells the administrator |
| `429 rate_limited`, `503 too_many_streams` | too many calls (`api.rate_limit_rps`); too many held calls (`api.max_streams`) | asks again later |

An answer that was not taken because of the application or the person is the event `approval_refused`:
several in a row mean a wrong setting, or a system that is not to be trusted.

## What people and the controller must know

- The system receives personal data: the identifier, `fields`, the application, the address and the time
  of the sign-in. The notice of the section «Personal data», the register of processing and the copy of
  data name it. **A new system, or more data for it, puts the published notice out of date.**
- Passwords, 2FA codes and secrets are never in the answers of the API.
- The events name the system: `approval_decided` with `by: api:<name>`, `system_connected`,
  `system_disconnected`, `approval_refused` ([events.md](events.md)).
