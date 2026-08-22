# Production install

The server speaks no TLS and should not: a reverse proxy stands in front of it
and `justcall` listens on loopback. Everything else in this document follows
from two questions: what is visible from the network, and how far the process
can reach.

There are two ways to deploy: [docker compose](#docker) — one command, three
containers, nothing built by hand — or the manual install below (systemd, your
own coturn, your own Caddy). Docker is simpler to start with; a manual install
gives more control over every piece.

## Docker

It installs with a single command, with no need to clone the repository:

```sh
curl -fsSL https://raw.githubusercontent.com/frum1/justcall-server/main/install.sh | sh
```

[install.sh](install.sh) asks — in English or in Russian — for the install
directory, the domain and the names the client shows (`DISPLAY_NAME`,
`ADMIN_DISPLAY_NAME`, an optional `ADMIN_CONTACT`), then fetches
`docker-compose.yml` and `Caddyfile` there, writes an `.env` with the domain and
two generated secrets, starts the containers and creates the first
administrator. Running it again is an upgrade: the images are pulled anew, the
questions come pre-filled with the current values, and `.env` and the database
stay as they were.

Root is not required: the directory is asked for, and `/opt/justcall` is merely
the default when the script does run as root — without it the default is
`~/justcall`. Access to docker is what actually matters, and under rootless
docker ports 80 and 443 have to be allowed separately
(`net.ipv4.ip_unprivileged_port_start=80`), otherwise Caddy gets no certificate.
Neither `--dir` nor `--yes` is needed for an ordinary install; `--yes` runs the
whole thing unattended from `JUSTCALL_*` variables, and `install.sh --help`
lists them.

There are three containers: `app` (the server itself, which does not face
outwards at all — its port is not published and only Caddy reaches it over the
internal network), `caddy` (the only one listening on 80/443, obtaining the
Let's Encrypt certificate itself) and `coturn` (the TURN relay, in the host's
network namespace — because of the relay port range).

The same thing by hand: put `docker-compose.yml`, `Caddyfile` and an `.env` with
`DOMAIN`, `TURN_SECRET`, `JWT_SECRET` next to each other and run
`docker compose up -d`.

Where things live:

| | |
|---|---|
| `.env` | the domain and the secrets, mode `0600` |
| the `justcall_data` volume | `users.db`. Backup: `docker compose cp app:/data/users.db ./users.db.bak` |
| the `caddy_data` volume | Caddy's certificates |

There is no separate `turnserver.conf`: coturn is configured by arguments right
in `docker-compose.yml`, with the domain and the secret substituted from `.env`.
It used to be a second file holding a copy of the same secret, and the two drifted
apart silently.

Check: `curl https://<domain>/healthz` → `{"status":"ok"}`.

Next comes the [checklist](#checklist-before-going-live) below: it applies to
Docker too, except for the items about the systemd unit, a hand-written Caddyfile
and `turnserver.conf` — those are replaced by `docker-compose.yml` and
`Caddyfile`. And after that, the manual install for those Docker does not suit.

## Checklist before going live

- [ ] `chmod 600 .env` — it holds `JWT_SECRET`, and with it a token of any role
      can be forged. The server warns at start if others can read the file;
- [ ] `chmod 600 firebase.json` if push is configured: that key sends
      notifications on behalf of your app. Checked the same way, at start;
- [ ] `BIND_ADDR=127.0.0.1:8080` — otherwise the port is reachable bypassing the
      proxy, i.e. over plain HTTP;
- [ ] `DEBUG_UI` is unset or `false`;
- [ ] `/admin/*` is closed off at the proxy (see the Caddyfile below);
- [ ] coturn has `denied-peer-ip` set for the private networks (with Docker they
      are already in `docker-compose.yml`, with a manual install in
      `turnserver.conf`);
- [ ] the server's `TURN_SECRET` and coturn's `static-auth-secret` are the same
      value (with Docker it is one variable from `.env`, nothing to duplicate);
- [ ] `DOMAIN` is the real external domain: the invite links and the TURN
      addresses are built from it;
- [ ] `users.db` lives in the service's state directory, not in the unpacked
      archive next to the binary;
- [ ] it has been verified that `curl https://<host>/healthz` returns
      `{"status":"ok"}` and **nothing else**.

## Reverse proxy (Caddy)

TLS, rate limits and cutting off the admin API happen here. The server itself
knows nothing about TLS.

```caddyfile
call.example.com {
	encode gzip

	# The admin API is not for the internet: it hands out logins, phone numbers
	# and call_ids, and matching those up shows who is talking to whom.
	# `justcallctl calls/online/status` is run from this very machine.
	@admin path /admin/*
	handle @admin {
		@outside not remote_ip 127.0.0.1/32 ::1 10.0.0.0/8
		respond @outside 404
		reverse_proxy 127.0.0.1:8080
	}

	# Signing in and registering compute argon2 — holding them back here is
	# cheaper than on the server: the server's attempt limit is tied to the
	# login and is worked around by rotating logins, while this one is tied
	# to the address.
	@auth path /auth/login /invites/redeem /invites/check
	handle @auth {
		rate_limit {
			zone auth {
				key {remote_host}
				events 20
				window 1m
			}
		}
		reverse_proxy 127.0.0.1:8080
	}

	handle {
		reverse_proxy 127.0.0.1:8080
	}

	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
		-Server
	}

	# An invite token lives in the link fragment and never reaches the server,
	# but there is still no reason to log query strings.
	log {
		output file /var/log/caddy/justcall.log
		format filter {
			request>uri query {
				delete token
			}
		}
	}
}
```

`rate_limit` comes from the [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit)
module, which is not in the standard build:
`xcaddy build --with github.com/mholt/caddy-ratelimit`. Everything works without
it, the limit just stays per-login only.

WebSockets are proxied with no extra configuration: Caddy passes `Upgrade`
through by itself. Just check that the response timeout does not cut long
connections short — by default it does not.

## systemd

The process needs: to read `.env`, to read and write `users.db`, and the
network. Nothing else, and that is worth pinning down in the unit.

```ini
[Unit]
Description=justcall signalling server
After=network.target

[Service]
Type=exec
ExecStart=/usr/local/bin/justcall
WorkingDirectory=/etc/justcall
User=justcall
Group=justcall

# users.db → /var/lib/justcall, the directory is created with mode 0700
StateDirectory=justcall
Environment=USERS_DB=/var/lib/justcall/users.db

Restart=on-failure
RestartSec=2

# The secrets are set explicitly (see below), so there is nothing to append
# to .env and the file system can stay read-only.
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
MemoryMax=512M

[Install]
WantedBy=multi-user.target
```

```sh
install -d -m 0750 -o justcall -g justcall /etc/justcall
install -m 0600 -o justcall -g justcall .env /etc/justcall/.env
```

**Set `JWT_SECRET` and `TURN_SECRET` in `.env` explicitly.** The server can
generate the missing ones and append them to the file, but with
`ProtectSystem=strict` the write will not go through: the secret then lives until
the next restart, and after it changes — invalidating every issued token. To
generate one:

```sh
head -c 32 /dev/urandom | base64 | tr -d '=' | tr '+/' '-_'
```

`justcallctl user …` and `invite …` write to the same database and run as the
same user:

```sh
sudo -u justcall USERS_DB=/var/lib/justcall/users.db justcallctl user add root --admin
```

## coturn

The widest access in the whole system is granted not by the server but by
coturn. Anyone signed in receives ephemeral credentials in `ready`, valid for
`TURN_TTL_SECS`, and with them can relay traffic anywhere — your private network
and the cloud metadata service included. This is the only place that limits it.

The relay has no TLS on purpose: DTLS-SRTP encrypts the media, and TURNS would
add nothing to that but a certificate to store somewhere and renew in time. If
the ports differ from 3478, set `TURN_URLS` in `.env` explicitly — by default the
server hands clients `turn:<DOMAIN>:3478` over UDP and TCP.

```conf
listening-port=3478
fingerprint

# The same secret as TURN_SECRET in the server's .env.
use-auth-secret
static-auth-secret=<the same value as TURN_SECRET>
realm=call.example.com

# Where relaying is FORBIDDEN. Without these lines the credentials handed out
# are a way into the local network: in a cloud, 169.254.169.254 serves the
# instance credentials.
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=224.0.0.0-255.255.255.255
denied-peer-ip=::1
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff

no-multicast-peers
no-tcp-relay

# Ceilings, so the relay does not become free transit.
total-quota=100
user-quota=6
max-bps=256000

# If the relay address differs from the external one (NAT, cloud):
#external-ip=<external IP>/<internal IP>
```

To check that coturn answers at all: the "Test TURN" button in the debug client
(`DEBUG_UI=true`) — it is the only thing that forces `relay`. If calls go
through but the button stays silent, media is travelling directly and there is
no fallback path.

## What stays open to the outside

| Endpoint                          | Authentication  | What it serves                    |
| --------------------------------- | --------------- | --------------------------------- |
| `GET /healthz`                    | none            | `{"status":"ok"}`, nothing more    |
| `GET /i`                          | none            | the registration page for a link   |
| `POST /invites/check`, `/redeem`   | the link token  | the invite state, the account      |
| `POST /auth/login`, `/refresh`    | password / token | a JWT                             |
| the rest of `/me/*`, `/users`, `/ws` | JWT          | only your own data and directory   |
| `/admin/*`                        | a JWT of role admin | **everything** — closed at the proxy |

The server makes two kinds of outgoing connections, both to Google and only when
FCM is configured: `oauth2.googleapis.com` (trading a signed JWT for an access
token) and `fcm.googleapis.com` (the sending itself). If the process goes out
through a filter, those two hosts have to be allowed, otherwise the wake-ups
silently fail to arrive: the log will show `push failed` and the caller will get
`ended{unreachable}`.

## What is not here

- **an absolute session lifetime.** `/auth/refresh` extends a token using a live
  token, so a stolen token can be extended indefinitely until the password is
  changed or the account is disabled. Changing the password
  (`justcallctl user passwd`) and `user disable` cut every session immediately —
  that is the revocation mechanism;
- **a limit on TCP connections.** The server limits the request time, the body
  size and the number of concurrent argon2 hashes, but connections are counted
  by the proxy;
- **logs of client addresses.** The server does not write them at all: when
  investigating an incident, look at Caddy's access log by the timestamps of the
  events in the server log.
