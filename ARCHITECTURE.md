EN | [RU](ARCHITECTURE.ru.md)

## JustCall Server — architecture

A short tour of what runs inside, what it is built on and which part talks to which. The server does **signalling only**: it passes the messages that let two clients find each other, and the call itself goes around it.

### Stack

- **Rust (edition 2024)**, [axum](https://github.com/tokio-rs/axum) on [tokio](https://tokio.rs) — the HTTP API and the WebSocket in one process.
- **SQLite** (`rusqlite`, bundled, WAL) — a single file holding everything: users, contacts, invites.
- **argon2** for passwords, **JWT (HS256)** for sessions.
- **Caddy** terminates TLS, **coturn** is the TURN relay. Both come as stock images.
- One library, two binaries: `justcall` (the server) and `justcallctl` (administration).

### The moving parts

| Module        | Responsibility                                                              |
| :------------ | :-------------------------------------------------------------------------- |
| `api.rs`      | HTTP: sign-in, invites, profile, contacts, admin views                      |
| `ws.rs`       | the WebSocket: parses a frame, hands it to the registry, writes the answer  |
| `registry.rs` | who is online and the call state machine — the only place transitions live  |
| `proto.rs`    | the wire messages and the dictionaries of statuses, reasons and error codes |
| `store.rs`    | SQLite: users, contacts, invites, the server's own secrets                  |
| `auth.rs`     | `UserId`, issuing and checking tokens                                       |
| `turn.rs`     | ephemeral credentials for coturn                                            |

### Who talks to whom

```
   client ──HTTPS/WSS──► caddy :443 ──http──► app :8080 ──► users.db (volume)
      │                                          │
      │                                    (shared TURN_SECRET via .env)
      │                                          ▼
      └────────── media, WebRTC ─────────►  coturn :3478
                  direct, or relayed        (only when direct fails)
```

- **Client → server.** Only Caddy listens on the outside; the server's port is not published and is reachable over the internal docker network alone. The HTTP API is for signing in and for the directory; the WebSocket carries the calls.
- **Client ↔ client.** Audio and video go straight between the devices over WebRTC. The server never sees them: it forwards SDP and ICE candidates without looking inside. Where a direct path cannot be found, the media goes through coturn — which is a relay, not a participant.
- **Server → outside.** Only to FCM, and only when a `firebase.json` is present: a push wakes the phone of a subscriber who holds no connection. It carries the caller's login and the call id, never SDP or tokens. Without the file the server opens no outgoing connections.
- **coturn** shares nothing with the server but `TURN_SECRET` in `.env`; the two never speak.
- **justcallctl** works both ways: `user` and `invite` open the database **directly** (no running server needed — that is how the first administrator is created), while `calls`, `online` and `status` sign in over HTTP to `/admin/*`. Caddy answers 404 to anyone outside the local network there, so those run from inside the container.

### Life of a call

The caller sends `invite`, and the server first asks the directory whether the two are mutual contacts: someone invisible is indistinguishable from someone who does not exist. Then it delivers `incoming` to the callee, and from there it only relays.

```
inviting ──► ringing ──► connecting ──► active
   │            │             │            │
   └────────────┴─────────────┴────────────┴──►  ended { reason }
```

| Step        | What travels                                                        |
| :---------- | :------------------------------------------------------------------ |
| `invite`    | the caller's SDP offer → `incoming` for the callee                  |
| `ringing`   | the callee's phone is ringing — the caller is told                  |
| `accept`    | the SDP answer travels back as `accepted`                           |
| `candidate` | ICE candidates, both ways, for as long as they keep coming          |
| `connected` | media is flowing; the call becomes `active`                         |
| `ended`     | `hangup`, `declined`, `busy`, `cancelled`, `timeout`, `peerOffline` |

Every stage before the conversation starts has a deadline, so nothing rings into the void; a call that reached `active` is left alone. A caller who is not connected simply gets `userOffline`: reachability lasts exactly as long as the WebSocket does. A short outage does not end a running call — the connection has a grace period to come back, and the client is handed the call back on reconnect.

### Push wake-up (optional)

The client registers a token with `POST /me/push-token` (and takes it back with `DELETE`); `fcm_supported` in `GET /server-info` says whether there is any point. A call to a subscriber without a connection enters `waking`: the caller's offer and ICE candidates are held until the phone connects, for at most `WAKE_TIMEOUT_SECS` (20) — then `ended{unreachable}`. A callee who is connected but has not answered `ringing` within `PUSH_NUDGE_SECS` (3) is pushed as well: Android freezes an app without closing its socket. The new connection gets `incoming` again.

### Access and secrets

- **Sessions.** A JWT signed with HS256. The role is read from the database rather than from the token, so a demotion takes effect at once; changing a password or disabling an account cuts every live session immediately.
- **The signing key.** Taken from `JWT_SECRET` when set. Otherwise it is generated once and kept in the database — the one place that outlives a restart, a container recreation included, so nobody is signed out by an upgrade.
- **Invites.** The database holds only the hash of the token. The token itself lives in the **fragment** of the link, which browsers never send to the server: it reaches neither the access log nor the application.
- **TURN.** Credentials are short-lived and are not stored anywhere: `expiry:user` signed with the shared secret, handed to the client along with `ready`.
- **Limits.** Sign-ins are capped per login, invites and phone changes per user, messages per connection — a connection that keeps overrunning is closed.

### Execution model

- The registry sits behind **one mutex**, and everything under it is synchronous, so the lock is never held across an `await`. Work that has to wait — timers — comes back from the transition as a list of effects and is spawned once the lock is released.
- SQLite is a **single connection** behind a mutex, so every query goes to the blocking pool. So does argon2, capped by a semaphore: without one a burst of sign-ins would eat both the CPU and the memory.
- **One connection per user.** A new one displaces the old, which is told `closed{replaced}` — a second device does not silently split the session in two.
