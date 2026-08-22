# justcall — signalling server

An implementation of [app_spec.md](app_spec.md). Signalling only: media is
established by ordinary ICE and never touches the server.

The client-facing API is described in [server_api.md](server_api.md) — that is
the document handed to the app developer.

## Installation

On a clean server it is a single command, with no need to clone the repository:

```sh
curl -fsSL https://raw.githubusercontent.com/frum1/justcall-server/main/install.sh | sh
```

The script asks — in English or in Russian, whichever you pick at the start —
where to install, what the domain is and what name the client should show, then
fetches `docker-compose.yml` and `Caddyfile`, writes an `.env` with the domain
and fresh secrets, starts three containers (the server, Caddy for TLS and
reverse proxying, coturn for the TURN relay) and creates the first
administrator. There is nothing to build: the image comes ready from GHCR
(`ghcr.io/frum1/justcall-server`), rebuilt on every push to `main`.

Root is not needed — only access to docker; run it through `sudo` if you want
the install to live in `/opt/justcall`, and without it if `~/justcall` (or any
other directory you name) suits you. What is needed is docker with the compose
plugin, free ports 80 and 443, and an A record for the domain pointing at this
machine: a Let's Encrypt certificate is issued against proven ownership of the
domain.

Check: `curl https://<domain>/healthz` → `{"status":"ok"}`.

Three files live in the install directory: `docker-compose.yml`, `Caddyfile` and
`.env`. Running the same command again is an upgrade: the images are pulled
anew, every question comes pre-filled with the current value, and the secrets
and the database stay as they were.

For an unattended install there is `--yes`: it asks nothing and takes the values
from `JUSTCALL_DOMAIN`, `JUSTCALL_DIR` and the rest of the `JUSTCALL_*`
variables. `install.sh --help` lists them.

**Configuration is one line.** Everything that differs between installs is
`DOMAIN` in `.env`: the site name for Caddy, the invite links, the coturn realm
and the TURN relay addresses for clients are all derived from it. The rest has
sensible defaults and is listed in [.env.example](.env.example).

Phone numbers are mandatory: subscribers see each other only by number, which is
why the script asks for the administrator's number right away.

```sh
cd /opt/justcall   # or wherever you installed it
docker compose exec app justcallctl user add anna            # one more account
docker compose exec app justcallctl invite create --by root  # or an invite link
docker compose logs -f app                                   # logs
```

The details — how the containers are put together, the checklist before going
live, a manual install without Docker (systemd, your own Caddy and coturn) —
are in [DEPLOYMENT.md](DEPLOYMENT.md).

## Push notifications (§14)

A mobile client cannot keep a WebSocket open around the clock, so the app has
two modes, and **the app itself picks between them**, not the server:

| Mode | What the client does | What the server does when the subscriber is offline |
|---|---|---|
| FCM | sends a token to `POST /me/push-token` | wakes the phone by push and holds the call |
| permanent WS | registers no token | answers the caller `error{user_offline}` — as before |

The fork is exactly the presence of a token in the database. Register nothing
(or remove the token with `DELETE /me/push-token`) and the server's behaviour is
precisely the old, pre-FCM one. That is why an old client keeps working without
a single change.

Whether the server can wake anyone at all the app learns from `fcm_supported` in
`GET /server-info`: without a service account file it is `false`, and offering
the FCM mode makes no sense.

**What a call to a sleeping subscriber looks like.** The `invite` is not
refused; it creates a call in the new `waking` status: a push goes out and the
caller hears ringing (no extra message reaches them). The app wakes up on the
data message, brings `/ws` up — and right after `ready` receives an ordinary
`incoming` with the held SDP. From that moment the call is no different from any
other, and the `RING_TIMEOUT_SECS` budget starts over. If nothing wakes up
within `WAKE_TIMEOUT_SECS`, the caller gets `ended{unreachable}` ("subscriber
unreachable"), as opposed to `ended{timeout}` — "did not pick up".

**Setup.** The Firebase service account is a `firebase.json` file next to the
server (the path is overridden by `FCM_SERVICE_ACCOUNT_FILE`, see the comment in
`.env.example`). With a docker install it is placed next to
`docker-compose.yml`, uncommenting one line there — the mount of the file into
the container. It is the very JSON the Firebase Console hands out under
"Generate new private key" — carried over as is, with no field editing and no
escaping of the newlines in the key. There is no separate "FCM token": HTTP v1
accepts only a Google OAuth token that lives for an hour, and the server issues
one for itself — it signs a JWT with the service account key, trades it for an
access token and keeps it in memory until it expires. Neither the key nor the
access token ever reaches the logs.

The message goes out **with a `data` field only**, no `notification`: an
incoming call is drawn by the app itself (a full-screen intent), not by the
system tray. The `ttl` is short — a wake-up a minute late calls nobody.

The tokens live in the `push_tokens` table, one per device (up to
`MAX_PUSH_TOKENS` per account, the extras evicted by age). The token is the
primary key: signing in with another account on the same phone **moves** it
rather than creating a second row, otherwise wake-ups would arrive for both.
A token FCM answered `UNREGISTERED` for is deleted by itself. Deleting an
account takes its tokens with it, by cascade.

**Important about `firebase.json`:** it holds the private key of the service
account. The server checks for mode `0600` at start and complains if the file is
world-readable — same as with `.env`.

## Administration: `justcallctl`

```sh
justcallctl invite create --by root      # a link a person creates an account with
justcallctl invite list [--json]         # the state of the issued links
justcallctl invite revoke <id>

justcallctl user add <login> [--admin]   # create directly; the password is asked silently
justcallctl user list [--json]
justcallctl user passwd <login>
justcallctl user phone <login> [<number>|--clear]  # show, set, clear
justcallctl user role <login> user|admin
justcallctl user disable|enable <login>  # disabling also revokes the issued JWTs
justcallctl user rm <login>

justcallctl calls  --login root          # live calls: who, whom, for how long
justcallctl online --login root          # who is connected
justcallctl status --login root          # both on one screen
```

The split is deliberate: `user …` and `invite …` edit the database **directly**
and need no server — that is how the first administrator is created on an empty
system. `calls`, `online` and `status` ask a running server over HTTP: live calls
exist only in its memory.

An invite can also be issued by an ordinary user, not only by `justcallctl`:
anyone signed in, with a `POST /me/invites` request. The role of such an invite
is always `user` (minting administrators this way is impossible), the lifetime
is fixed at 48 hours and the rate is limited. That is how the members of a home
calling app invite their friends themselves without pestering the administrator
over every little thing; `justcallctl invite create` remains for the `admin`
role and a configurable lifetime.

**There is exactly one admin, and they are in charge.** While one exists,
`user add --admin`, `user role … admin` and `invite create --role admin` refuse
with the text "an admin already exists", and `/invites/redeem` for such an
invite refuses with the code `admin_exists`, even when the link was issued in
advance, while there was no admin yet. Demoting the acting admin
(`user role root user`) is still possible — it frees the seat for somebody else.
The guarantee lives in the schema (a partial unique index over `role = 'admin'`),
not in code alone, so it cannot be worked around by a race between `justcallctl`
and the server. A database with two admins left over from earlier versions is not
touched on upgrade: the start refuses and names the number of admins — the extra
ones are demoted by hand (`user role <login> user`) before restarting.

The database is shared, so a user created from the CLI can sign in immediately
without restarting the server, and somebody who registered through an invite
shows up in `user list` right away. Concurrent access from two processes is
sorted out by SQLite itself (WAL plus a five-second lock wait), which is why
there are no lock files and no re-reading by mtime anywhere in the code.

An invite is a link of the form `https://call.example.com/i#<token>`, one-shot
and expiring (48 hours by default). The token is hidden in the fragment: a
browser never sends it to the server, so the link does not settle in proxy logs.
Only its SHA-256 is stored on disk, so the link cannot be shown twice — a lost
one is revoked and reissued. The address for the link comes from `DOMAIN`.

The address and the account for remote commands come from the environment:
`JUSTCALL_URL`, `JUSTCALL_ADMIN`, `JUSTCALL_PASSWORD` or `JUSTCALL_TOKEN`.
`.env` is picked up, so neither `USERS_DB` nor `DOMAIN` (the invite link is built
from it) usually needs to be given.

## Tests

```sh
cargo test
```

- `src/<module>/tests.rs` — 122 unit tests, one file per module. The main one is
  `src/registry/tests.rs`: the whole §7.4 state machine, with no network and no
  runtime, since `Inner` is fully synchronous and the effects (timers, pushes)
  are returned by value and checked directly; the directory's answer is passed
  to it by value, so the visibility rule drags no database along. Plus `store`
  (hashes, invites, numbers and mutual contacts, schema migration, a shared
  database, the migration from JSON — on an in-memory database), `auth`
  (signature, expiry, revoking access) and `push` (assembling and signing the
  OAuth assertion — with no network: the tests never send anything to FCM).
- `tests/e2e.rs` — 58 scenarios over a real server process and real WebSocket
  connections, with shortened timeouts: the §16 acceptance list, signing in with
  a password, the attempt limit, registration by invite, the `/users` directory,
  numbers and address books, registering and removing a push token, the rights
  on `/admin/*`, starting on a bare directory. Plus the network surface: the
  debug page and `?token=` behind the flag, the silent `/healthz`, the number
  enumeration limit, the response headers.
- `tests/cli.rs` — 15 `justcallctl` scenarios over the real binary.

## What the tests do not cover

- the media part of §16 (two browsers, sound both ways, different networks) —
  checked by hand only;
- live sending to FCM: neither the OAuth exchange nor `messages:send` runs in
  the tests — both need a real service account and a real device. Checked by
  hand, following the scenario in the "Push notifications" section. Everything
  short of the network (which call is created, which effects are returned, what
  happens on timeout) is covered by `src/registry/tests.rs`;
- `WS_PONG_TIMEOUT_SECS`: a tungstenite client answers pings automatically, and
  checking it needs a deliberately "mute" client;
- JWT expiry over time (checked only with a synthetically assembled token with a
  past `exp`, not by waiting out `JWT_TTL_SECS`).

## Deviations from the specification

- the authentication of §4 (`tokens.json`) is replaced with a login/password
  pair and JWTs: argon2id hashes in an SQLite database, the `user`/`admin`
  roles, `/auth/login`, `/auth/refresh`, registration by invite and a read-only
  admin API. The requirement of §4 is honoured: turning a request into a
  `UserId` still happens in one module;
- `/healthz` from §5.1 serves only `{"status":"ok"}`. The user and call counters
  are gone from the open endpoint: "calls: 1" reveals that somebody is talking
  right now — the very knowledge that busy state was removed from the directory
  to hide. The §16 item "`/healthz` shows 0 calls after all the scenarios" is
  checked through `/admin/calls`;
- the debug page at `/` and accepting the token in `?token=` are switched on by
  the `DEBUG_UI` flag and are off by default. The page is a full signalling
  console, and a token in the query string settles in the reverse proxy's logs;
  `/i` is not behind the flag: accounts are created through it;
- `ended` goes to **both** sides on termination, the initiator of `hangup`
  included (§9.1 only draws the delivery to the other side). That keeps ending
  idempotent and leaves the client nothing to guess;
- exceeding the length of `sdp`/`candidate` returns `rate_limited`, not
  `bad_request` — by the letter of §13 ("exceeded → `error{code:"rate_limited"}`"
  applies to the whole table of limits, lengths included);
- an `invite` from a user who is already in a call returns `busy` — from the set
  of codes §7.4 lists for `invite`;
- `reject` may refine the reason: a `busy` from the client is passed on as
  `ended{busy}`, everything else as `ended{declined}`;
- instead of `tokio-stream` from §12.3 we use `futures-util` (we need `split()`
  for the WebSocket), plus `async-trait` for the `PushSender` of §14;
- **§9.2 and §14: a call to an offline subscriber is no longer always a
  refusal.** By the specification an `invite` to an offline callee returns
  `user_offline` at once and the push follows after — meaning the wake-up
  changes nothing and a woken subscriber has nowhere to call. Now, if the
  subscriber has a push token, the call is created in the new `waking` status
  and waits for them to connect (`WAKE_TIMEOUT_SECS`); if they do not, it ends
  with the new reason `ended{unreachable}`. For a subscriber **without** tokens
  everything stayed literally as in §9.2: `user_offline` at once, no call is
  created, no push goes anywhere. Hence the two new values in the dictionaries of
  §6.3 — `waking` in `CallStatus` and `unreachable` in `Reason`;
- **subscriber visibility and busy state.** The specification has no directory at
  all, and the `/users` of version 0.2 showed every created user, busy state
  included. The rule is different now, and stricter:

  - an account has **a number of its own** and **an address book** of other
    people's numbers. Neither is verified: a number is written down on trust;
  - a subscriber is visible only if **both** sides added each other's numbers.
    A person without a number of their own sees nobody and is seen by nobody;
  - you can only call people who are in the directory. An `invite` to anyone
    else answers `user_offline` — the same as a call to a non-existent login,
    and before every check that depends on the callee: neither `busy` nor a push
    reaches them, so enumerating logins is pointless;
  - **busy state is gone from the directory entirely.** Two rows busy at the
    same time revealed that those two were talking to each other. Whether a
    subscriber is busy is now learned only by whoever called them — from the
    `error{busy}` the client shows as "The line is busy". Presence (`online`)
    stayed: it gives nothing away about who is talking to whom.
