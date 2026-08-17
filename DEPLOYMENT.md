# Боевая установка

Сервер не умеет TLS и не должен: снаружи стоит обратный прокси, `justcall`
слушает loopback. Всё остальное в этом документе — следствие двух вопросов:
что видно из сети и до чего дотягивается процесс.

Порядок такой: сначала [чек-лист](#чек-лист-перед-выкаткой), потом конфиги.

## Чек-лист перед выкаткой

- [ ] `chmod 600 .env` — в нём `JWT_SECRET`, а по нему подделывается токен
      с любой ролью, и `FCM_PRIVATE_KEY`, если настроены пуши: по этому ключу
      шлют уведомления от имени вашего приложения. Сервер предупреждает при
      старте, если файл читают другие;
- [ ] `BIND_ADDR=127.0.0.1:8080` — иначе порт доступен в обход прокси, то есть
      по plain HTTP;
- [ ] `DEBUG_UI` не задан или `false`;
- [ ] `/admin/*` закрыт на прокси (см. Caddyfile ниже);
- [ ] в `turnserver.conf` прописаны `denied-peer-ip` для приватных сетей;
- [ ] `TURN_SECRET` в `.env` и `static-auth-secret` в `turnserver.conf`
      совпадают;
- [ ] `PUBLIC_URL` — реальный внешний адрес: из него собираются ссылки-приглашения;
- [ ] `users.db` лежит в каталоге состояния сервиса, а не в распакованном
      архиве с бинарником;
- [ ] проверено, что `curl https://<хост>/healthz` отдаёт `{"status":"ok"}`
      и **ничего больше**.

## Обратный прокси (Caddy)

TLS, лимиты и отсечение админского API — здесь. Сам сервер про TLS не знает.

```caddyfile
call.example.com {
	encode gzip

	# Админское API не для интернета: оно отдаёт логины, номера телефонов
	# и call_id, по совпадению которых видно, кто с кем разговаривает.
	# `justcallctl calls/online/status` запускают с этой же машины.
	@admin path /admin/*
	handle @admin {
		@outside not remote_ip 127.0.0.1/32 ::1 10.0.0.0/8
		respond @outside 404
		reverse_proxy 127.0.0.1:8080
	}

	# Вход и регистрация считают argon2 — их дешевле придержать здесь,
	# чем на сервере: лимит попыток у сервера привязан к логину и
	# ротацией логинов обходится, а этот — к адресу.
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

	# Токен приглашения живёт в якоре ссылки и до сервера не доходит, но
	# query-строки логировать всё равно незачем.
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

`rate_limit` — из модуля [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit),
в стандартную сборку он не входит: `xcaddy build --with github.com/mholt/caddy-ratelimit`.
Без него всё работает, но лимит остаётся только на логин.

WebSocket проксируется без дополнительной настройки: Caddy пропускает
`Upgrade` сам. Проверьте только, что таймаут ответа не режет долгие
соединения — по умолчанию не режет.

## systemd

Процессу нужны: чтение `.env`, чтение и запись `users.db`, сеть. Больше
ничего, и это стоит закрепить в юните.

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

# users.db → /var/lib/justcall, каталог создаётся с правами 0700
StateDirectory=justcall
Environment=USERS_DB=/var/lib/justcall/users.db

Restart=on-failure
RestartSec=2

# Секреты заданы явно (см. ниже), поэтому дописывать в .env нечего
# и файловая система может быть только для чтения.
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

**Задайте `JWT_SECRET` и `TURN_SECRET` в `.env` явно.** Сервер умеет
генерировать недостающие и дописывать их в файл, но при `ProtectSystem=strict`
запись не пройдёт: секрет останется жить до перезапуска, а после рестарта
сменится — и все выданные токены станут недействительными. Сгенерировать:

```sh
head -c 32 /dev/urandom | base64 | tr -d '=' | tr '+/' '-_'
```

`justcallctl user …` и `invite …` пишут в ту же базу и запускаются от того же
пользователя:

```sh
sudo -u justcall USERS_DB=/var/lib/justcall/users.db justcallctl user add root --admin
```

## coturn

Самый широкий доступ во всей системе выдаёт не сервер, а coturn. Любой
вошедший получает в `ready` эфемерные креды на `TURN_TTL_SECS` и с ними может
релеить трафик куда угодно — включая вашу приватную сеть и метадата-сервис
облака. Ограничивается это только здесь.

```conf
listening-port=3478
tls-listening-port=443
fingerprint

# Тот же секрет, что TURN_SECRET в .env сервера.
use-auth-secret
static-auth-secret=<то же значение, что TURN_SECRET>
realm=call.example.com

cert=/etc/letsencrypt/live/call.example.com/fullchain.pem
pkey=/etc/letsencrypt/live/call.example.com/privkey.pem

# Куда релеить НЕЛЬЗЯ. Без этих строк выданные креды — проход в локальную
# сеть: 169.254.169.254 в облаке отдаёт учётные данные инстанса.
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

# Потолки, чтобы релей не стал бесплатным транзитом.
total-quota=100
user-quota=6
max-bps=256000

# Интерфейс управления не нужен вовсе.
no-cli

# Если relay-адрес отличается от внешнего (NAT, облако):
#external-ip=<внешний IP>/<внутренний IP>
```

Проверка, что coturn вообще отвечает: кнопка «Тест TURN» в отладочном клиенте
(`DEBUG_UI=true`) — она единственная форсирует `relay`. Если звонки идут, а
кнопка молчит, значит медиа ходит напрямую и запасного пути нет.

## Что остаётся открытым наружу

| Ручка                            | Аутентификация | Что отдаёт                       |
| -------------------------------- | -------------- | -------------------------------- |
| `GET /healthz`                   | нет            | `{"status":"ok"}`, больше ничего  |
| `GET /i`                         | нет            | страницу регистрации по ссылке    |
| `POST /invites/check`, `/redeem`  | токен из ссылки | состояние приглашения, учётку     |
| `POST /auth/login`, `/refresh`   | пароль / токен | JWT                               |
| остальное `/me/*`, `/users`, `/ws` | JWT           | только своё и свой справочник     |
| `/admin/*`                       | JWT роли admin | **всё** — закрывается на прокси   |

Исходящих соединений у сервера два, и оба — к Google, только если настроен
FCM: `oauth2.googleapis.com` (обмен подписанного JWT на access-токен) и
`fcm.googleapis.com` (собственно отправка). Если наружу процесс выпускается
через фильтр, эти два хоста нужно разрешить, иначе будильники молча не дойдут:
в логе будет `push failed`, а звонящий получит `ended{unreachable}`.

## Чего здесь нет

- **абсолютного срока сессии.** `/auth/refresh` продлевает токен по живому
  токену, и угнанный токен продлевается сколько угодно, пока не сменят пароль
  или не заблокируют учётку. Смена пароля (`justcallctl user passwd`) и
  `user disable` обрывают все сессии немедленно — это и есть способ отзыва;
- **лимита на TCP-соединения.** Сервер ограничивает время запроса, размер тела
  и число одновременных argon2, но соединения считает прокси;
- **логов клиентских адресов.** Сервер их не пишет вовсе: при разборе инцидента
  смотрите access-лог Caddy по времени событий из лога сервера.
