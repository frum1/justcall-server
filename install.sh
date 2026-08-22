#!/bin/sh
# Installing justcall:
#
#   curl -fsSL https://raw.githubusercontent.com/frum1/justcall-server/main/install.sh \
#     | sudo sh -s -- call.example.com
#
# The script fetches docker-compose.yml and Caddyfile, writes .env with the
# domain and the secrets, starts the containers and creates the first admin.
# Running it again is an upgrade: .env and the database stay as they were.
#
# Needs: docker with the compose plugin, free ports 80/443 and an A record for
# the domain pointing at this machine — without it Let's Encrypt issues nothing.
set -eu

REPO=${JUSTCALL_REPO:-frum1/justcall-server}
REF=${JUSTCALL_REF:-main}
DIR=${JUSTCALL_DIR:-/opt/justcall}
DOMAIN=${JUSTCALL_DOMAIN:-}
START=yes

# Asking through /dev/tty: the script is run from a pipe, its own text is on stdin.
if [ -r /dev/tty ] && [ -w /dev/tty ]; then TTY=/dev/tty; else TTY=""; fi

say() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die() { printf '\nerror: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<USAGE
justcall — install and upgrade

  install.sh [<domain>] [--dir <directory>] [--ref <branch|tag>] [--no-start]

  <domain>     the server name, e.g. call.example.com
  --dir        where to install (default /opt/justcall)
  --ref        which revision of the repository to take (default main)
  --no-start   only prepare the directory, do not start the containers
USAGE
}

while [ $# -gt 0 ]; do
	case $1 in
	--dir) DIR=${2:?--dir without a value}; shift 2 ;;
	--dir=*) DIR=${1#--dir=}; shift ;;
	--ref) REF=${2:?--ref without a value}; shift 2 ;;
	--ref=*) REF=${1#--ref=}; shift ;;
	--no-start) START=no; shift ;;
	-h | --help) usage; exit 0 ;;
	-*) usage >&2; die "unknown option: $1" ;;
	*) DOMAIN=$1; shift ;;
	esac
done

# ------------------------------------------------------------------- checks

command -v docker >/dev/null 2>&1 ||
	die "no docker. Install it: https://docs.docker.com/engine/install/"
docker compose version >/dev/null 2>&1 ||
	die "docker is there, the compose plugin is not: install docker-compose-plugin"
docker info >/dev/null 2>&1 ||
	die "docker does not answer. Start the daemon or add yourself to the docker group (or use sudo)"

if [ -z "$DOMAIN" ]; then
	[ -n "$TTY" ] || { usage >&2; die "no domain given"; }
	printf 'Server domain (e.g. call.example.com): ' >"$TTY"
	read -r DOMAIN <"$TTY"
fi
DOMAIN=$(printf '%s' "$DOMAIN" | tr -d ' \t' | sed -e 's,^https\?://,,' -e 's,/.*$,,')
case $DOMAIN in
*[!a-zA-Z0-9.-]* | *..* | .* | -* | *.) die "the domain \"$DOMAIN\" does not look right" ;;
*.*) ;;
*) die "a fully qualified domain name is required, not \"$DOMAIN\"" ;;
esac

if command -v getent >/dev/null 2>&1 && ! getent hosts "$DOMAIN" >/dev/null 2>&1; then
	note "warning: $DOMAIN does not resolve to an address right now."
	note "Point an A record at this machine, otherwise there will be no certificate."
fi

mkdir -p "$DIR" 2>/dev/null || die "no permission for $DIR — use sudo or pass --dir"
[ -w "$DIR" ] || die "no write permission for $DIR — use sudo"

# -------------------------------------------------------------- stand files

BASE="https://raw.githubusercontent.com/$REPO/$REF"

fetch() { # <url> <destination>
	tmp="$2.new"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL "$1" -o "$tmp" || die "could not download $1"
	elif command -v wget >/dev/null 2>&1; then
		wget -qO "$tmp" "$1" || die "could not download $1"
	else
		die "curl or wget is required"
	fi
	[ -s "$tmp" ] || die "empty response for $1"
	mv "$tmp" "$2"
}

say "fetching docker-compose.yml and Caddyfile ($REPO@$REF)"
fetch "$BASE/docker-compose.yml" "$DIR/docker-compose.yml"
fetch "$BASE/Caddyfile" "$DIR/Caddyfile"

# ---------------------------------------------------------------------- .env

ENV_FILE="$DIR/.env"

# 43 base62 characters — the same 256 bits the server generates for itself.
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 43; }

env_get() { sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | head -n1; }

env_set() { # <key> <value>
	if [ -f "$ENV_FILE" ] && grep -q "^$1=" "$ENV_FILE"; then
		awk -v k="$1" -v v="$2" -F= '
			$1 == k && !done { print k "=" v; done = 1; next } { print }
		' "$ENV_FILE" >"$ENV_FILE.new" && mv "$ENV_FILE.new" "$ENV_FILE"
	else
		printf '%s=%s\n' "$1" "$2" >>"$ENV_FILE"
	fi
}

umask 077
if [ -f "$ENV_FILE" ]; then
	say "found $ENV_FILE — secrets and settings stay as they are"
	[ "$(env_get DOMAIN)" = "$DOMAIN" ] || {
		note "domain: $(env_get DOMAIN) -> $DOMAIN"
		env_set DOMAIN "$DOMAIN"
	}
else
	say "writing $ENV_FILE"
	cat >"$ENV_FILE" <<ENV
# The server domain: everything else is derived from it — the site name for
# Caddy, invite links, the coturn realm, the TURN addresses for clients.
DOMAIN=$DOMAIN

# TURN_SECRET is shared by the server and coturn; changing JWT_SECRET
# invalidates issued tokens — clients sign in again.
TURN_SECRET=
JWT_SECRET=

# What the client shows to the user (GET /server-info).
DISPLAY_NAME=$DOMAIN
ADMIN_DISPLAY_NAME=admin

# The remaining settings are in .env.example in the repository.
ENV
fi
# A secret is created only when missing: re-running the install must not
# invalidate issued tokens or break a working relay.
[ -n "$(env_get TURN_SECRET)" ] || env_set TURN_SECRET "$(rand)"
[ -n "$(env_get JWT_SECRET)" ] || env_set JWT_SECRET "$(rand)"
chmod 600 "$ENV_FILE"

if [ "$START" = no ]; then
	say "done: $DIR is prepared, no containers were started"
	note "start: docker compose -f $DIR/docker-compose.yml up -d"
	exit 0
fi

# ---------------------------------------------------------------- containers

compose() { docker compose -f "$DIR/docker-compose.yml" "$@"; }

say "pulling images"
compose pull --quiet

say "starting containers"
compose up -d

say "waiting for the certificate for $DOMAIN (up to two minutes)"
ready=no
i=0
while [ "$i" -lt 60 ]; do
	if curl -fsS --max-time 5 "https://$DOMAIN/healthz" >/dev/null 2>&1; then
		ready=yes
		break
	fi
	sleep 2
	i=$((i + 1))
done

if [ "$ready" = yes ]; then
	note "https://$DOMAIN/healthz answers"
else
	note "no certificate yet. Usually that is DNS: the A record for $DOMAIN must"
	note "point at this machine, and ports 80 and 443 must be free."
	note "Details: docker compose -f $DIR/docker-compose.yml logs caddy"
fi

# ---------------------------------------------------------------- first admin
#
# justcallctl creates users straight in the database, the server is not needed
# for that. Without an account the server is useless, so we ask right away.

if [ "$(compose exec -T app justcallctl user list --json 2>/dev/null || echo err)" = "[]" ]; then
	if [ -n "$TTY" ]; then
		say "creating the administrator"
		printf 'Login [root]: ' >"$TTY"
		read -r login <"$TTY"
		[ -n "$login" ] || login=root
		compose exec app justcallctl user add "$login" --admin <"$TTY"

		# The phone number is required: subscribers only find each other by number.
		printf 'Phone number (this is how people find you, e.g. +1 555 000-0001): ' >"$TTY"
		read -r phone <"$TTY"
		[ -z "$phone" ] || compose exec -T app justcallctl user phone "$login" "$phone"
	else
		say "there is no administrator yet — create one (a terminal is needed):"
		note "docker compose -f $DIR/docker-compose.yml exec app justcallctl user add root --admin"
		note "docker compose -f $DIR/docker-compose.yml exec app justcallctl user phone root '+1 555 000-0001'"
	fi
fi

say "done: https://$DOMAIN"
note "invite someone: docker compose -f $DIR/docker-compose.yml exec app justcallctl invite create --by root"
note "logs:           docker compose -f $DIR/docker-compose.yml logs -f app"
note "upgrade:        run this same install command again"
