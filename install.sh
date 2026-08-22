#!/bin/sh
# Installing justcall:
#
#   curl -fsSL https://raw.githubusercontent.com/frum1/justcall-server/main/install.sh | sh
#
# The script asks for a language, the install directory, the domain and the names
# the client shows, then fetches docker-compose.yml and Caddyfile, writes .env
# with the domain and the secrets, starts the containers and creates the first
# administrator. Running it again is an upgrade: .env and the database stay as
# they were, and every question comes pre-filled with the current value.
#
# Root is not required: the directory is asked for, and /opt/justcall is merely
# the default when the script does happen to run as root. What is required is
# docker with the compose plugin, free ports 80/443 and an A record for the
# domain pointing at this machine — without it Let's Encrypt issues nothing.
set -eu

REPO=${JUSTCALL_REPO:-frum1/justcall-server}
REF=${JUSTCALL_REF:-main}
DIR=${JUSTCALL_DIR:-}
DOMAIN=${JUSTCALL_DOMAIN:-}
START=yes
ASSUME_YES=no
ANSWER=""

# Asking through /dev/tty: the script is normally run from a pipe, so its own
# text — not the user — is what sits on stdin. The device is opened for real and
# not merely tested with -r: without a controlling terminal (a systemd unit, a
# cron job) /dev/tty is right there in place and still refuses to open.
if (exec 3<>/dev/tty) 2>/dev/null; then TTY=/dev/tty; else TTY=""; fi

# ------------------------------------------------------------------ language
#
# Everything the script says exists twice, side by side at the point of use:
# `t <english> <russian>`. The guess from the locale is only a default for the
# question asked further down.

case "${JUSTCALL_LANG:-${LC_ALL:-${LANG:-}}}" in
ru | ru[_.-]* | RU | Russian | russian) RU=yes ;;
*) RU=no ;;
esac

t() { if [ "$RU" = yes ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

# -------------------------------------------------------------------- colour

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
	B=$(printf '\033[1m') D=$(printf '\033[2m') R=$(printf '\033[0m')
	RED=$(printf '\033[31m') GRN=$(printf '\033[32m')
	YLW=$(printf '\033[33m') CYA=$(printf '\033[36m')
else
	B="" D="" R="" RED="" GRN="" YLW="" CYA=""
fi

STEP=0
TOTAL=9

step() { # <format> [args…] — a numbered stage with its own heading
	_f=$1
	shift
	STEP=$((STEP + 1))
	printf "\n${CYA}${B}[%d/%d]${R} ${B}${_f}${R}\n" "$STEP" "$TOTAL" "$@"
}
info() { _f=$1; shift; printf "      ${D}${_f}${R}\n" "$@"; }
ok() { _f=$1; shift; printf "      ${GRN}✓${R} ${_f}\n" "$@"; }
warn() { _f=$1; shift; printf "      ${YLW}!${R} ${_f}\n" "$@"; }
die() { _f=$1; shift; printf "\n${RED}${B}✗ %s${R} ${_f}\n\n" "$(t 'error:' 'ошибка:')" "$@" >&2; exit 1; }

# ------------------------------------------------------------------- asking

ask() { # <question> <default> — the answer lands in $ANSWER
	_q=$1 _d=$2
	if [ -z "$TTY" ]; then ANSWER=$_d; return 0; fi
	if [ -n "$_d" ]; then
		printf "${B}?${R} %s ${D}[%s]${R}: " "$_q" "$_d" >"$TTY"
	else
		printf "${B}?${R} %s: " "$_q" >"$TTY"
	fi
	# The answer comes back in a variable and not through $(…): a subshell could
	# not report that the input has ended, and a question that keeps re-asking
	# itself on a closed stream is an endless loop.
	if IFS= read -r ANSWER <"$TTY"; then
		[ -n "$ANSWER" ] || ANSWER=$_d
	else
		# Ctrl-D or a stream that has run out: there is nobody to ask any more.
		printf '\n' >"$TTY"
		TTY=""
		ANSWER=$_d
	fi
}

ask_yn() { # <question> <y|n default> — yes/no in $ANSWER
	_q=$1 _d=$2
	if [ -z "$TTY" ]; then [ "$_d" = y ] && ANSWER=yes || ANSWER=no; return 0; fi
	[ "$_d" = y ] && _h="Y/n" || _h="y/N"
	while [ -n "$TTY" ]; do
		printf "${B}?${R} %s ${D}[%s]${R}: " "$_q" "$_h" >"$TTY"
		if ! IFS= read -r _a <"$TTY"; then
			printf '\n' >"$TTY"
			TTY=""
			break
		fi
		case ${_a:-$_d} in
		y | Y | yes | Yes | YES | д | да | Да | ДА) ANSWER=yes; return 0 ;;
		n | N | no | No | NO | н | нет | Нет | НЕТ) ANSWER=no; return 0 ;;
		esac
	done
	[ "$_d" = y ] && ANSWER=yes || ANSWER=no
}

row() { # <label> <value> — a column that does not slide about in Russian:
	# printf pads by bytes, and a Cyrillic letter is two of them, so the width
	# is counted in characters (UTF-8 continuation bytes thrown away).
	_w=$(printf '%s' "$1" | LC_ALL=C awk '{ n = length($0); print n - gsub(/[\200-\277]/, "") }')
	_p=""
	while [ "${_w:-0}" -lt 18 ]; do _p="$_p "; _w=$((_w + 1)); done
	printf "      %s%s  %s\n" "$1" "$_p" "$2"
}

# Trims the ends and throws away control characters: a stray tab or a pasted
# newline inside .env turns into a broken variable that only shows up later,
# as a container refusing to start.
clean() { printf '%s' "$1" | tr -d '\000-\037' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'; }

# ---------------------------------------------------------------- arguments

usage() {
	if [ "$RU" = yes ]; then
		cat <<USAGE
justcall — установка и обновление

  install.sh [--dir <каталог>] [--ref <ветка|тег>] [--no-start] [--yes]

  --dir        куда ставить (по умолчанию спрашивается)
  --ref        какую ревизию репозитория взять (по умолчанию main)
  --no-start   только подготовить каталог, контейнеры не запускать
  --yes        ничего не спрашивать: значения берутся из JUSTCALL_* и умолчаний
  --lang       en или ru

Домен спрашивается во время работы скрипта; для --yes задайте JUSTCALL_DOMAIN.

Переменные окружения — подставляются как ответы по умолчанию:
  JUSTCALL_DOMAIN, JUSTCALL_DIR, JUSTCALL_DISPLAY_NAME,
  JUSTCALL_ADMIN_DISPLAY_NAME, JUSTCALL_ADMIN_CONTACT, JUSTCALL_LANG,
  JUSTCALL_REPO, JUSTCALL_REF
USAGE
	else
		cat <<USAGE
justcall — install and upgrade

  install.sh [--dir <directory>] [--ref <branch|tag>] [--no-start] [--yes]

  --dir        where to install (asked for by default)
  --ref        which revision of the repository to take (default main)
  --no-start   only prepare the directory, do not start the containers
  --yes        ask nothing: values come from JUSTCALL_* and the defaults
  --lang       en or ru

The domain is asked for while the script runs; with --yes set JUSTCALL_DOMAIN.

Environment variables — they become the default answers:
  JUSTCALL_DOMAIN, JUSTCALL_DIR, JUSTCALL_DISPLAY_NAME,
  JUSTCALL_ADMIN_DISPLAY_NAME, JUSTCALL_ADMIN_CONTACT, JUSTCALL_LANG,
  JUSTCALL_REPO, JUSTCALL_REF
USAGE
	fi
}

while [ $# -gt 0 ]; do
	case $1 in
	--dir) DIR=${2:?--dir without a value}; shift 2 ;;
	--dir=*) DIR=${1#--dir=}; shift ;;
	--ref) REF=${2:?--ref without a value}; shift 2 ;;
	--ref=*) REF=${1#--ref=}; shift ;;
	--lang) case ${2:?--lang without a value} in ru*) RU=yes ;; *) RU=no ;; esac; shift 2 ;;
	--lang=*) case ${1#--lang=} in ru*) RU=yes ;; *) RU=no ;; esac; shift ;;
	--no-start) START=no; shift ;;
	-y | --yes) ASSUME_YES=yes; shift ;;
	-h | --help) usage; exit 0 ;;
	-*) usage >&2; die "$(t 'unknown option: %s' 'неизвестный ключ: %s')" "$1" ;;
	*)
		# It used to be `install.sh call.example.com`. The domain is asked for
		# now, so the argument only supplies the default for that question.
		DOMAIN=$1
		shift
		;;
	esac
done

[ "$START" = yes ] || TOTAL=6
[ "$ASSUME_YES" = no ] || TTY=""

if [ -z "$TTY" ] && [ "$ASSUME_YES" = no ]; then
	die "$(t 'no terminal to ask questions on. Either download the script and run it as a file, or pass --yes and set JUSTCALL_DOMAIN/JUSTCALL_DIR.' \
		'нет терминала, чтобы задать вопросы. Либо скачайте скрипт и запустите файлом, либо передайте --yes и задайте JUSTCALL_DOMAIN/JUSTCALL_DIR.')"
fi

# --------------------------------------------------------------- the opening

printf "\n${B}${CYA}justcall${R} ${B}—%s${R}\n" "$(t ' a signalling server for calls' ' сервер сигнализации для звонков')"
printf "${D}%s${R}\n" "$(t 'install and upgrade: three containers — the server, Caddy (TLS) and coturn (TURN relay).' \
	'установка и обновление: три контейнера — сервер, Caddy (TLS) и coturn (TURN-ретранслятор).')"

if [ -n "$TTY" ]; then
	[ "$RU" = yes ] && _ld=2 || _ld=1
	printf "\n${B}?${R} Language / Язык — 1) English  2) Русский ${D}[%s]${R}: " "$_ld" >"$TTY"
	IFS= read -r _l <"$TTY" || _l=""
	case ${_l:-$_ld} in
	2 | ru | RU | Ru | рус | русский) RU=yes ;;
	1 | en | EN | En | eng | english) RU=no ;;
	*) : ;;
	esac
fi

# ------------------------------------------------------------------- checks

step "$(t 'Environment' 'Проверка окружения')"
info "$(t 'What has to be in place before anything is written to disk.' \
	'Что должно быть на месте, прежде чем что-то попадёт на диск.')"

command -v docker >/dev/null 2>&1 ||
	die "$(t 'docker is not installed. Install it: https://docs.docker.com/engine/install/' \
		'docker не установлен. Поставьте его: https://docs.docker.com/engine/install/')"

docker compose version </dev/null >/dev/null 2>&1 ||
	die "$(t 'docker is there, the compose plugin is not. Install docker-compose-plugin — the stack is described in docker-compose.yml.' \
		'docker есть, а плагина compose нет. Поставьте docker-compose-plugin — стенд описан в docker-compose.yml.')"

docker info </dev/null >/dev/null 2>&1 ||
	die "$(t 'docker does not answer. Start the daemon (systemctl start docker), or add yourself to the docker group (usermod -aG docker %s) and log in again — or run this script through sudo.' \
		'docker не отвечает. Запустите демон (systemctl start docker) или добавьте себя в группу docker (usermod -aG docker %s) и перезайдите — либо запустите скрипт через sudo.')" \
		"$(id -un)"

_dv=$(docker version --format '{{.Server.Version}}' </dev/null 2>/dev/null || true)
ok "$(t 'docker %s with the compose plugin' 'docker %s с плагином compose')" "${_dv:-—}"

command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 ||
	die "$(t 'curl or wget is required: the script downloads docker-compose.yml and Caddyfile.' \
		'нужен curl или wget: скрипт скачивает docker-compose.yml и Caddyfile.')"

if [ "$(id -u)" -eq 0 ]; then
	ok "$(t 'running as root' 'запуск от root')"
else
	ok "$(t 'running as %s — root is not needed, only access to docker' \
		'запуск от %s — root не нужен, достаточно доступа к docker')" "$(id -un)"
fi

# Rootless docker cannot bind 80/443 without help, and Caddy needs both for the
# certificate. Better to say so now than to read it out of the logs later.
if docker info </dev/null 2>/dev/null | grep -qi 'rootless'; then
	warn "$(t 'docker runs in rootless mode: ports below 1024 are unavailable to it by default.' \
		'docker работает в rootless-режиме: порты ниже 1024 ему по умолчанию недоступны.')"
	info "$(t 'Allow them: sysctl net.ipv4.ip_unprivileged_port_start=80 (or grant CAP_NET_BIND_SERVICE to rootlesskit).' \
		'Разрешите их: sysctl net.ipv4.ip_unprivileged_port_start=80 (или выдайте CAP_NET_BIND_SERVICE для rootlesskit).')"
fi

# ---------------------------------------------------------------- directory

step "$(t 'Install directory' 'Каталог установки')"
info "$(t 'Three files live there: docker-compose.yml, Caddyfile and .env with the secrets. The database itself is in a docker volume, not here.' \
	'Там будут лежать три файла: docker-compose.yml, Caddyfile и .env с секретами. Сама база — в docker-томе, а не здесь.')"

if [ -z "$DIR" ]; then
	if [ "$(id -u)" -eq 0 ]; then DIR=/opt/justcall; else DIR="$HOME/justcall"; fi
fi

while :; do
	ask "$(t 'Directory' 'Каталог')" "$DIR"
	DIR=$(clean "$ANSWER")
	case $DIR in
	"~") DIR=$HOME ;;
	"~/"*) DIR=$HOME/${DIR#\~/} ;;
	esac
	[ -n "$DIR" ] || continue
	if mkdir -p "$DIR" 2>/dev/null && [ -w "$DIR" ]; then break; fi
	warn "$(t 'no permission for %s. Pick another directory, or re-run the script through sudo.' \
		'нет прав на %s. Выберите другой каталог или перезапустите скрипт через sudo.')" "$DIR"
	[ -n "$TTY" ] || die "$(t 'cannot write to %s' 'запись в %s невозможна')" "$DIR"
done
DIR=$(cd "$DIR" && pwd)
ENV_FILE="$DIR/.env"

if [ -f "$ENV_FILE" ]; then
	MODE=upgrade
	ok "$(t 'found an existing install in %s — this run is an upgrade' \
		'найдена установка в %s — этот запуск будет обновлением')" "$DIR"
	info "$(t 'The secrets and the database stay as they are; every question is pre-filled with the current value.' \
		'Секреты и база останутся прежними; каждый вопрос подставит текущее значение.')"
else
	MODE=fresh
	ok "$(t 'installing into %s' 'ставим в %s')" "$DIR"
fi

env_get() { sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | head -n1; }

# ------------------------------------------------------------------- domain

step "$(t 'Domain' 'Домен')"
info "$(t 'Everything is derived from it: the Caddy site name and its certificate, invite links, the coturn realm and the TURN addresses handed to clients.' \
	'Из него выводится всё: имя сайта для Caddy и его сертификат, ссылки-приглашения, realm для coturn и TURN-адреса для клиентов.')"

[ -n "$DOMAIN" ] || DOMAIN=$(env_get DOMAIN)

while :; do
	ask "$(t 'Server domain (e.g. call.example.com)' 'Домен сервера (например call.example.com)')" "$DOMAIN"
	DOMAIN=$(clean "$ANSWER")
	# A URL instead of a name, capitals, a trailing slash — all of it happens, and
	# the domain goes on to be the coturn realm and the site name for Caddy.
	DOMAIN=$(printf '%s' "$DOMAIN" | sed -e 's,^[A-Za-z][A-Za-z0-9+.-]*://,,' -e 's,[/?].*$,,' | tr 'A-Z' 'a-z')
	case $DOMAIN in
	"") ;;
	*[!a-zA-Z0-9.-]* | *..* | .* | -* | *.)
		warn "$(t 'the domain "%s" does not look right' 'домен «%s» выглядит неправильно')" "$DOMAIN" ;;
	*.*) break ;;
	*)
		warn "$(t 'a fully qualified name is required, e.g. call.example.com — not "%s"' \
			'нужно полное имя, например call.example.com, а не «%s»')" "$DOMAIN" ;;
	esac
	[ -n "$TTY" ] || die "$(t 'the domain is not set: pass JUSTCALL_DOMAIN' 'домен не задан: передайте JUSTCALL_DOMAIN')"
	DOMAIN=""
done

if command -v getent >/dev/null 2>&1 && ! getent hosts "$DOMAIN" >/dev/null 2>&1; then
	warn "$(t '%s does not resolve to an address right now.' 'сейчас %s не резолвится в адрес.')" "$DOMAIN"
	info "$(t 'Point an A record at this machine: the certificate is issued against proven ownership of the domain, and without DNS there will be none.' \
		'Направьте A-запись на эту машину: сертификат выдаётся по подтверждённому владению доменом, без DNS его не будет.')"
else
	ok "$(t '%s resolves' '%s резолвится')" "$DOMAIN"
fi

# Ports 80/443 are Caddy's. On an upgrade they are held by this very install, so
# there is nothing to warn about.
if [ "$MODE" = fresh ] && command -v ss >/dev/null 2>&1; then
	for _p in 80 443; do
		if ss -ltnH 2>/dev/null | grep -q ":$_p "; then
			warn "$(t 'port %s is already taken. Caddy needs 80 and 443; free them or the certificate will not be issued.' \
				'порт %s уже занят. Caddy нужны 80 и 443; освободите их, иначе сертификат не выдадут.')" "$_p"
		fi
	done
fi

# ---------------------------------------------------------------- appearance

step "$(t 'What the client will show' 'Что увидит клиент')"
info "$(t 'These go to a signed-in client through GET /server-info. They are cosmetic and can be changed later in .env.' \
	'Это отдаётся клиенту после входа через GET /server-info. Косметика — потом меняется в .env.')"

DISPLAY_NAME=$(env_get DISPLAY_NAME)
ADMIN_DISPLAY_NAME=$(env_get ADMIN_DISPLAY_NAME)
ADMIN_CONTACT=$(env_get ADMIN_CONTACT)
[ -n "$DISPLAY_NAME" ] || DISPLAY_NAME=${JUSTCALL_DISPLAY_NAME:-$DOMAIN}
[ -n "$ADMIN_DISPLAY_NAME" ] || ADMIN_DISPLAY_NAME=${JUSTCALL_ADMIN_DISPLAY_NAME:-Admin}
[ -n "$ADMIN_CONTACT" ] || ADMIN_CONTACT=${JUSTCALL_ADMIN_CONTACT:-}

ask "$(t 'Server name, as people see it' 'Название сервера, как его видят люди')" "$DISPLAY_NAME"
DISPLAY_NAME=$(clean "$ANSWER")
ask "$(t 'How the administrator is introduced' 'Как представлен администратор')" "$ADMIN_DISPLAY_NAME"
ADMIN_DISPLAY_NAME=$(clean "$ANSWER")
info "$(t 'Optional: where to write to the administrator — a handle or an address. Empty, and the line stays out of .env; a lone dash clears the one already there.' \
	'Необязательно: куда писать администратору — ник или адрес. Пусто — строки в .env не будет; один дефис стирает уже записанную.')"
ask "$(t 'Administrator contact' 'Контакт администратора')" "$ADMIN_CONTACT"
ADMIN_CONTACT=$(clean "$ANSWER")
[ "$ADMIN_CONTACT" != "-" ] || ADMIN_CONTACT=""

# `$` and a backtick are substitution for docker compose: the same .env is both
# the container's environment and the source for ${…} in docker-compose.yml.
for _v in "$DISPLAY_NAME" "$ADMIN_DISPLAY_NAME" "$ADMIN_CONTACT"; do
	case $_v in
	*'$'* | *'`'*)
		warn "$(t '"%s" holds $ or a backtick — docker compose treats those as substitution.' \
			'в «%s» есть $ или обратная кавычка — docker compose поймёт их как подстановку.')" "$_v" ;;
	esac
done

# ------------------------------------------------------------------ summary

printf "\n${B}%s${R}\n" "$(t 'To be done:' 'Что будет сделано:')"
row "$(t 'directory' 'каталог')" "$DIR"
row "$(t 'domain' 'домен')" "https://$DOMAIN"
row "$(t 'server name' 'название сервера')" "$DISPLAY_NAME"
row "$(t 'administrator' 'администратор')" "$ADMIN_DISPLAY_NAME${ADMIN_CONTACT:+ ($ADMIN_CONTACT)}"
row "$(t 'revision' 'ревизия')" "$REPO@$REF"
if [ "$START" = yes ]; then
	row "$(t 'containers' 'контейнеры')" "$(t 'pull and start' 'скачать и запустить')"
else
	row "$(t 'containers' 'контейнеры')" "$(t 'not started (--no-start)' 'не запускать (--no-start)')"
fi

if [ -n "$TTY" ]; then
	ask_yn "$(t 'Carry on?' 'Продолжаем?')" y
	[ "$ANSWER" = yes ] ||
		{ printf "\n%s\n\n" "$(t 'Nothing was changed.' 'Ничего не изменено.')"; exit 0; }
fi

# --------------------------------------------------------------- stand files

step "$(t 'docker-compose.yml and Caddyfile' 'docker-compose.yml и Caddyfile')"
info "$(t 'The stack description, taken from the repository %s@%s. These two files are not edited by hand: everything that differs between installs lives in .env.' \
	'Описание стенда, берётся из репозитория %s@%s. Эти два файла руками не правят: всё, что различается между установками, лежит в .env.')" "$REPO" "$REF"

BASE="https://raw.githubusercontent.com/$REPO/$REF"

fetch() { # <url> <destination>
	tmp="$2.new"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL "$1" -o "$tmp" </dev/null || die "$(t 'could not download %s' 'не удалось скачать %s')" "$1"
	else
		wget -qO "$tmp" "$1" </dev/null || die "$(t 'could not download %s' 'не удалось скачать %s')" "$1"
	fi
	[ -s "$tmp" ] || die "$(t 'empty response for %s' 'пустой ответ на %s')" "$1"
	mv "$tmp" "$2"
	ok "%s" "${2##*/}"
}

fetch "$BASE/docker-compose.yml" "$DIR/docker-compose.yml"
fetch "$BASE/Caddyfile" "$DIR/Caddyfile"

# ---------------------------------------------------------------------- .env

step "$(t 'Settings and secrets (.env)' 'Настройки и секреты (.env)')"

# 43 base62 characters — the same 256 bits the server generates for itself.
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 43; }

env_set() { # <key> <value> — the value goes through the environment, so that
	# neither awk nor the shell touches backslashes inside it.
	if [ -f "$ENV_FILE" ] && grep -q "^$1=" "$ENV_FILE"; then
		JC_K=$1 JC_V=$2 awk '
			BEGIN { k = ENVIRON["JC_K"]; v = ENVIRON["JC_V"] }
			!seen && index($0, k "=") == 1 { print k "=" v; seen = 1; next }
			{ print }
		' "$ENV_FILE" >"$ENV_FILE.new" && mv "$ENV_FILE.new" "$ENV_FILE"
	else
		printf '%s=%s\n' "$1" "$2" >>"$ENV_FILE"
	fi
}

env_unset() { # <key> — for a cleared optional value
	[ -f "$ENV_FILE" ] || return 0
	grep -q "^$1=" "$ENV_FILE" || return 0
	grep -v "^$1=" "$ENV_FILE" >"$ENV_FILE.new" && mv "$ENV_FILE.new" "$ENV_FILE"
}

umask 077
if [ "$MODE" = fresh ]; then
	cat >"$ENV_FILE" <<ENV
# The server domain: everything else is derived from it — the site name for
# Caddy, invite links, the coturn realm, the TURN addresses for clients.
DOMAIN=$DOMAIN

# TURN_SECRET is shared by the server and coturn; changing JWT_SECRET
# invalidates issued tokens — clients sign in again.
TURN_SECRET=
JWT_SECRET=

# What the client shows to the user (GET /server-info).
DISPLAY_NAME=$DISPLAY_NAME
ADMIN_DISPLAY_NAME=$ADMIN_DISPLAY_NAME
ENV
	[ -z "$ADMIN_CONTACT" ] || printf 'ADMIN_CONTACT=%s\n' "$ADMIN_CONTACT" >>"$ENV_FILE"
	cat >>"$ENV_FILE" <<'ENV'

# The remaining settings are in .env.example in the repository.
ENV
	ok "$(t 'written %s' 'записан %s')" "$ENV_FILE"
else
	for _k in DOMAIN DISPLAY_NAME ADMIN_DISPLAY_NAME; do
		eval _new=\$$_k
		_old=$(env_get "$_k")
		if [ "$_old" != "$_new" ]; then
			env_set "$_k" "$_new"
			ok "%s: %s → %s" "$_k" "${_old:-—}" "$_new"
		fi
	done
	ok "$(t 'the secrets in %s are untouched' 'секреты в %s не тронуты')" "$ENV_FILE"
fi

if [ "$MODE" = upgrade ]; then
	if [ -n "$ADMIN_CONTACT" ]; then
		[ "$(env_get ADMIN_CONTACT)" = "$ADMIN_CONTACT" ] || {
			env_set ADMIN_CONTACT "$ADMIN_CONTACT"
			ok "ADMIN_CONTACT: %s" "$ADMIN_CONTACT"
		}
	else
		env_unset ADMIN_CONTACT
	fi
fi

# A secret is created only when missing: re-running the install must not
# invalidate issued tokens or break a working relay.
if [ -z "$(env_get TURN_SECRET)" ]; then
	env_set TURN_SECRET "$(rand)"
	ok "$(t 'TURN_SECRET generated — the server and coturn share it' \
		'сгенерирован TURN_SECRET — он общий у сервера и coturn')"
fi
if [ -z "$(env_get JWT_SECRET)" ]; then
	env_set JWT_SECRET "$(rand)"
	ok "$(t 'JWT_SECRET generated — sign-in tokens are signed with it' \
		'сгенерирован JWT_SECRET — им подписываются токены входа')"
fi
chmod 600 "$ENV_FILE"
info "$(t 'Mode 0600: JWT_SECRET is in there, and with it a token of any role can be forged.' \
	'Права 0600: внутри JWT_SECRET, а с ним подделывается токен любой роли.')"

if [ "$START" = no ]; then
	printf "\n${GRN}${B}%s${R}\n" "$(t 'Ready: the directory is prepared, no containers were started.' \
		'Готово: каталог подготовлен, контейнеры не запускались.')"
	printf "      %s\n\n" "docker compose -f $DIR/docker-compose.yml up -d"
	exit 0
fi

# ---------------------------------------------------------------- containers

# This script is normally read from stdin (curl … | sh), and that same stdin is
# handed to whatever is run from it. `docker compose` — `exec` above all — reads
# it and swallows the part of the script the shell has not parsed yet, which ends
# as "unexpected end of file" somewhere in the middle. Hence /dev/null on every
# call; the only one that needs a real terminal asks for it explicitly.
compose() { docker compose -f "$DIR/docker-compose.yml" "$@" </dev/null; }

compose_tty() { docker compose -f "$DIR/docker-compose.yml" "$@" <"$TTY"; }

step "$(t 'Images' 'Образы')"
info "$(t 'Nothing is built here: the server image comes ready from GHCR, and Caddy and coturn are the official ones.' \
	'Здесь ничего не собирается: образ сервера приходит готовым из GHCR, Caddy и coturn — официальные.')"
compose pull --quiet
ok "$(t 'pulled' 'скачаны')"

step "$(t 'Starting up' 'Запуск')"
info "$(t 'app — the server itself, its port is not published; caddy — the only one on 80/443; coturn — the relay, in the host network namespace.' \
	'app — сам сервер, его порт наружу не опубликован; caddy — единственный на 80/443; coturn — ретранслятор, в сетевом пространстве хоста.')"
compose up -d
ok "$(t 'containers are up' 'контейнеры подняты')"

printf "      ${D}%s${R}" "$(t 'waiting for the certificate for '"$DOMAIN"' (up to two minutes) ' \
	'ждём сертификат для '"$DOMAIN"' (до двух минут) ')"
ready=no
i=0
while [ "$i" -lt 60 ]; do
	if curl -fsS --max-time 5 "https://$DOMAIN/healthz" </dev/null >/dev/null 2>&1; then
		ready=yes
		break
	fi
	sleep 2
	printf '.'
	i=$((i + 1))
done
printf "${R}\n"

if [ "$ready" = yes ]; then
	ok "$(t 'https://%s/healthz answers' 'https://%s/healthz отвечает')" "$DOMAIN"
else
	warn "$(t 'no certificate yet.' 'сертификата пока нет.')"
	info "$(t 'Usually that is DNS: the A record for %s must point at this machine, and ports 80 and 443 must be free.' \
		'Обычно дело в DNS: A-запись для %s должна указывать на эту машину, а порты 80 и 443 быть свободны.')" "$DOMAIN"
	info "%s" "docker compose -f $DIR/docker-compose.yml logs caddy"
fi

# ---------------------------------------------------------------- first admin
#
# justcallctl creates users straight in the database, the server is not needed
# for that. Without an account the server is useless, so we ask right away.

step "$(t 'The first administrator' 'Первый администратор')"

USERS=$(compose exec -T app justcallctl user list --json 2>/dev/null | tr -d '\r' || true)
login=""

if [ -z "$USERS" ]; then
	warn "$(t 'could not ask the server about existing accounts — apparently it did not start.' \
		'не удалось спросить сервер про учётные записи — видимо, он не поднялся.')"
	info "%s" "docker compose -f $DIR/docker-compose.yml logs app"
elif [ "$USERS" != "[]" ]; then
	ok "$(t 'accounts already exist — nothing to create' 'учётные записи уже есть — создавать нечего')"
elif [ -z "$TTY" ]; then
	warn "$(t 'there is no administrator yet, and a terminal is needed to create one:' \
		'администратора ещё нет, а для его создания нужен терминал:')"
	info "%s" "docker compose -f $DIR/docker-compose.yml exec app justcallctl user add root --admin"
	info "%s" "docker compose -f $DIR/docker-compose.yml exec app justcallctl user phone root '+1 555 000-0001'"
else
	info "$(t 'The account is created straight in the database — the server is not asked. It gets the admin role: access to calls, online and status.' \
		'Учётная запись заводится прямо в базе — сервер об этом не спрашивают. Роль будет admin: доступ к calls, online и status.')"
	ask "$(t 'Login' 'Логин')" root
	login=$(clean "$ANSWER")
	[ -n "$login" ] || login=root

	info "$(t 'Now the password — it is typed blind, twice.' 'Теперь пароль — вводится вслепую, дважды.')"
	if compose_tty exec app justcallctl user add "$login" --admin; then
		ok "$(t 'the administrator %s is created' 'администратор %s создан')" "$login"

		# The number is what people find each other by: there is no other
		# directory in the app, so an account without one is invisible.
		info "$(t 'The number is the only way subscribers find each other — 5 to 20 digits, the format does not matter.' \
			'Номер — единственный способ, которым абоненты находят друг друга: от 5 до 20 цифр, формат не важен.')"
		while :; do
			ask "$(t 'Phone number (e.g. +1 555 000-0001)' 'Номер телефона (например +7 900 123-45-67)')" ""
			phone=$(clean "$ANSWER")
			if [ -z "$phone" ]; then
				warn "$(t 'without a number nobody will be able to find you; set it later with justcallctl user phone' \
					'без номера вас никто не найдёт; задать позже — justcallctl user phone')"
				break
			fi
			digits=$(printf '%s' "$phone" | tr -dc '0-9')
			if [ "${#digits}" -lt 5 ]; then
				warn "$(t 'too few digits: at least 5' 'слишком мало цифр: нужно хотя бы 5')"
			elif [ "${#digits}" -gt 20 ]; then
				warn "$(t 'too many digits: at most 20' 'слишком много цифр: не больше 20')"
			elif compose exec -T app justcallctl user phone "$login" "$phone"; then
				ok "$(t 'the number is set: %s' 'номер записан: %s')" "$digits"
				break
			fi
		done

		ask_yn "$(t 'Issue an invite link for someone right away?' 'Выпустить ссылку-приглашение прямо сейчас?')" n
		if [ "$ANSWER" = yes ]; then
			info "$(t 'The token lives in the fragment of the link and never reaches the server. Good for 48 hours.' \
				'Токен живёт во фрагменте ссылки и до сервера не доходит. Действует 48 часов.')"
			compose exec -T app justcallctl invite create --by "$login" || true
		fi
	else
		# A mismatched password or a taken login: not a reason to drop out of the
		# script — everything else is already in place.
		login=""
		warn "$(t 'the account was not created. Try again:' 'учётная запись не создана. Попробуйте ещё раз:')"
		info "%s" "docker compose -f $DIR/docker-compose.yml exec app justcallctl user add root --admin"
	fi
fi

# ------------------------------------------------------------------ the end

printf "\n${GRN}${B}%s${R} ${B}https://%s${R}\n\n" "$(t 'Ready:' 'Готово:')" "$DOMAIN"
printf "${B}%s${R}\n" "$(t 'Useful:' 'Пригодится:')"
row "$(t 'invite' 'пригласить')" "docker compose -f $DIR/docker-compose.yml exec app justcallctl invite create --by ${login:-root}"
row "$(t 'logs' 'логи')" "docker compose -f $DIR/docker-compose.yml logs -f app"
row "$(t 'settings' 'настройки')" "$ENV_FILE"
row "$(t 'backup' 'бэкап')" "docker compose -f $DIR/docker-compose.yml cp app:/data/users.db ./users.db.bak"
row "$(t 'upgrade' 'обновление')" "$(t 'run this same command again' 'запустить эту же команду ещё раз')"
printf '\n'
