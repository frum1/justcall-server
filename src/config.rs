//! Чтение и валидация конфигурации (§3).
//!
//! Все таймауты живут здесь и только здесь — их придётся крутить при отладке
//! на мобильных сетях.

use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use crate::errors::ConfigError;
use crate::secrets;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub turn_urls: Vec<String>,
    pub turn_secret: String,
    pub turn_ttl_secs: u64,
    pub ring_timeout: Duration,
    pub connect_timeout: Duration,
    pub reconnect_grace: Duration,
    pub ws_ping_interval: Duration,
    pub ws_pong_timeout: Duration,
    pub max_msg_bytes: usize,
    pub users_db: String,
    /// Ключ подписи JWT. Наружу не отдаётся и в логи не пишется.
    pub jwt_secret: String,
    pub jwt_ttl_secs: u64,
    /// Файл для `/.well-known/assetlinks.json` (Android App Links). Пока
    /// приложения нет — `None`, и ручка отвечает 404.
    pub assetlinks_file: Option<String>,
    /// Отладочная страница на `/` и приём токена в `?token=`.
    ///
    /// По умолчанию **выключено**: и то, и другое нужно только разработчику.
    /// Страница — полноценная консоль сигналинга, а токен в query оседает
    /// в access-логах обратного прокси и в истории браузера. Боевой клиент
    /// ставит `Authorization: Bearer`, и ему всё это не нужно.
    ///
    /// `/i` флаг не трогает: ссылка-приглашение — боевая ручка.
    pub debug_ui: bool,
    /// Внешний адрес сервера: из него строятся ссылки-приглашения — что в
    /// `justcallctl`, что в `POST /me/invites`.
    pub public_url: String,
    /// Доменное имя сервера, как его показывает `GET /server-info`.
    /// По умолчанию выводится из `PUBLIC_URL`.
    pub server_name: String,
    /// Человекочитаемое имя сервера — то, что клиент показывает пользователю.
    pub display_name: String,
    /// Как клиент подпишет администратора сервера.
    pub admin_display_name: String,
    /// Куда написать администратору (телеграм, почта…). `None`, если не задано.
    pub admin_contact: Option<String>,
    /// Минимальная версия клиента, которую сервер ещё обслуживает: по ней
    /// приложение решает, не пора ли предложить обновление.
    pub min_client_version: u32,
    /// Доступ к FCM (§14). `None` — пуши выключены, и сервер работает как
    /// раньше: до офлайн-абонента дозвониться нельзя. Клиент узнаёт об этом
    /// из `fcm_supported` в `GET /server-info`.
    pub fcm: Option<FcmConfig>,
    /// Сколько ждать, пока разбуженный пушем клиент поднимет соединение.
    /// Всё это время звонящий слышит гудки, поэтому счёт на десятки секунд:
    /// холодный старт приложения по data-сообщению — это единицы секунд.
    ///
    /// С `ring_timeout` не связан: как только приглашение доставлено, бюджет
    /// дозвона начинает отсчитываться заново — гудки для вызываемого только
    /// тогда и начинаются.
    pub wake_timeout: Duration,
}

/// Сервисный аккаунт Firebase: по нему сервер сам выписывает себе OAuth-токен
/// для FCM HTTP v1 (§14).
#[derive(Clone)]
pub struct FcmConfig {
    pub project_id: String,
    pub client_email: String,
    /// PEM закрытого ключа сервисного аккаунта. Наружу не отдаётся и в логи
    /// не пишется — отсюда и ручной `Debug` ниже.
    pub private_key: String,
}

impl fmt::Debug for FcmConfig {
    /// Конфигурация целиком попадает в лог при отладке; закрытый ключ в нём
    /// оказаться не должен ни при каких обстоятельствах.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FcmConfig")
            .field("project_id", &self.project_id)
            .field("client_email", &self.client_email)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl Config {
    /// `env_file` — путь, откуда dotenvy взял переменные: туда же дописываются
    /// секреты, если их не задали (см. [`crate::secrets`]).
    pub fn from_env(env_file: Option<&Path>) -> Result<Self, ConfigError> {
        let bind_addr: SocketAddr = parse_or("BIND_ADDR", "0.0.0.0:8080")?;

        let turn_urls: Vec<String> = required("TURN_URLS")?
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if turn_urls.is_empty() {
            return Err(ConfigError::Invalid {
                key: "TURN_URLS",
                msg: "no urls after parsing".into(),
            });
        }

        // Секреты, которых нет, генерируются и сохраняются — иначе первый
        // запуск требует придумать два ключа, а самый частый исход этого
        // требования — копипаста из примера.
        let mut generated: Vec<(&'static str, String)> = Vec::new();
        let turn_secret = optional("TURN_SECRET").unwrap_or_else(|| {
            let value = secrets::generate();
            generated.push(("TURN_SECRET", value.clone()));
            value
        });

        let turn_ttl_secs: u64 = parse_or("TURN_TTL_SECS", "21600")?;
        if turn_ttl_secs < 3600 {
            // §8: TTL обязан заведомо перекрывать максимальную длительность звонка.
            tracing::warn!(
                turn_ttl_secs,
                "TURN_TTL_SECS below 1h is risky: coturn allocation refresh may fail mid-call"
            );
        }

        let jwt_secret = match optional("JWT_SECRET") {
            Some(value) => {
                if value.len() < MIN_JWT_SECRET_LEN {
                    // HS256 с коротким ключом подбирается офлайн по одному
                    // перехваченному токену: это ошибка запуска, а не warn.
                    return Err(ConfigError::Invalid {
                        key: "JWT_SECRET",
                        msg: format!("must be at least {MIN_JWT_SECRET_LEN} characters"),
                    });
                }
                value
            }
            None => {
                let value = secrets::generate();
                generated.push(("JWT_SECRET", value.clone()));
                value
            }
        };

        if !generated.is_empty() {
            secrets::announce_and_persist(env_file, &generated);
        }

        let public_url = optional("PUBLIC_URL")
            .map(|v| v.trim_end_matches('/').to_owned())
            .unwrap_or_else(|| "http://127.0.0.1:8080".into());
        let server_name =
            optional("SERVER_NAME").unwrap_or_else(|| derive_server_name(&public_url));

        let cfg = Config {
            bind_addr,
            turn_urls,
            turn_secret,
            turn_ttl_secs,
            jwt_secret,
            jwt_ttl_secs: parse_or("JWT_TTL_SECS", "86400")?,
            ring_timeout: secs(parse_or("RING_TIMEOUT_SECS", "60")?),
            connect_timeout: secs(parse_or("CONNECT_TIMEOUT_SECS", "30")?),
            reconnect_grace: secs(parse_or("RECONNECT_GRACE_SECS", "30")?),
            ws_ping_interval: secs(parse_or("WS_PING_INTERVAL_SECS", "20")?),
            ws_pong_timeout: secs(parse_or("WS_PONG_TIMEOUT_SECS", "60")?),
            max_msg_bytes: parse_or("MAX_MSG_BYTES", "65536")?,
            users_db: env::var("USERS_DB").unwrap_or_else(|_| DEFAULT_USERS_DB.into()),
            assetlinks_file: optional("ASSETLINKS_FILE"),
            debug_ui: flag("DEBUG_UI")?,
            public_url: public_url.clone(),
            server_name: server_name.clone(),
            display_name: optional("DISPLAY_NAME").unwrap_or_else(|| server_name.clone()),
            admin_display_name: optional("ADMIN_DISPLAY_NAME").unwrap_or_else(|| "admin".into()),
            admin_contact: optional("ADMIN_CONTACT"),
            min_client_version: parse_or("MIN_CLIENT_VERSION", "1")?,
            fcm: fcm_from_env()?,
            wake_timeout: secs(parse_or("WAKE_TIMEOUT_SECS", "20")?),
        };

        if cfg.ws_pong_timeout <= cfg.ws_ping_interval {
            return Err(ConfigError::Invalid {
                key: "WS_PONG_TIMEOUT_SECS",
                msg: "must be greater than WS_PING_INTERVAL_SECS".into(),
            });
        }
        if cfg.max_msg_bytes < MAX_SDP_BYTES {
            return Err(ConfigError::Invalid {
                key: "MAX_MSG_BYTES",
                msg: format!("must be at least {MAX_SDP_BYTES} to fit an SDP"),
            });
        }
        Ok(cfg)
    }
}

#[cfg(test)]
impl Config {
    /// Значения по умолчанию для юнит-тестов; сеть не поднимается.
    pub fn for_tests() -> Config {
        Config {
            bind_addr: "127.0.0.1:0".parse().expect("valid addr"),
            turn_urls: vec!["turn:example.com:3478".into()],
            turn_secret: "secret".into(),
            turn_ttl_secs: 21600,
            ring_timeout: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(30),
            reconnect_grace: Duration::from_secs(30),
            ws_ping_interval: Duration::from_secs(20),
            ws_pong_timeout: Duration::from_secs(60),
            max_msg_bytes: 65536,
            users_db: DEFAULT_USERS_DB.into(),
            jwt_secret: "test-secret-that-is-long-enough-32".into(),
            jwt_ttl_secs: 3600,
            assetlinks_file: None,
            debug_ui: false,
            public_url: "http://127.0.0.1:8080".into(),
            server_name: "localhost".into(),
            display_name: "test server".into(),
            admin_display_name: "admin".into(),
            admin_contact: None,
            min_client_version: 1,
            fcm: None,
            wake_timeout: Duration::from_secs(20),
        }
    }
}

/// Все три переменные или ни одной: наполовину заданный сервисный аккаунт —
/// это опечатка, и молча выключенные из-за неё пуши потом ищут неделю.
fn fcm_from_env() -> Result<Option<FcmConfig>, ConfigError> {
    let project_id = optional("FCM_PROJECT_ID");
    let client_email = optional("FCM_CLIENT_EMAIL");
    let private_key = optional("FCM_PRIVATE_KEY");

    match (project_id, client_email, private_key) {
        (None, None, None) => Ok(None),
        (Some(project_id), Some(client_email), Some(private_key)) => Ok(Some(FcmConfig {
            project_id,
            client_email,
            private_key: unescape_pem(&private_key),
        })),
        (project_id, client_email, private_key) => {
            let missing: Vec<&str> = [
                ("FCM_PROJECT_ID", project_id.is_none()),
                ("FCM_CLIENT_EMAIL", client_email.is_none()),
                ("FCM_PRIVATE_KEY", private_key.is_none()),
            ]
            .into_iter()
            .filter_map(|(key, absent)| absent.then_some(key))
            .collect();
            Err(ConfigError::Invalid {
                key: "FCM_PROJECT_ID",
                msg: format!("для FCM не хватает переменных: {}", missing.join(", ")),
            })
        }
    }
}

/// Ключ из JSON сервисного аккаунта — многострочный, а в `.env` он живёт одной
/// строкой с `\n`. Кавычки dotenvy разбирает сам, но переменную можно задать и
/// мимо файла, поэтому escape-последовательность разворачиваем здесь: в PEM
/// обратный слэш не встречается, так что спутать не с чем.
fn unescape_pem(raw: &str) -> String {
    raw.replace("\\n", "\n")
}

/// Общий для сервера и `justcallctl` путь по умолчанию.
pub const DEFAULT_USERS_DB: &str = "./users.db";

/// 256 бит энтропии для HS256; в символах — с запасом.
pub const MIN_JWT_SECRET_LEN: usize = 32;

/// Попыток входа на один логин за окно. Лимит на логин, а не на IP: за обратным
/// прокси все адреса одинаковые, а защищать надо именно учётную запись.
pub const LOGIN_RATE_LIMIT: usize = 10;
pub const LOGIN_RATE_WINDOW: Duration = Duration::from_secs(60);

/// Смен собственного номера на пользователя за окно.
///
/// Занятый чужой учёткой номер отвечает `phone_taken`, а свободный — успехом:
/// и то, и другое отвечает на вопрос «есть ли у этого номера учётная запись».
/// Без лимита любой вошедший перебирает диапазон номеров и получает список
/// абонентов сервиса — то есть ровно то, что скрывает правило взаимной
/// видимости. Свой номер меняют раз в жизни, поэтому пять в час не жмут
/// никому, кроме перебирающего.
pub const PHONE_CHANGE_LIMIT: usize = 5;
pub const PHONE_CHANGE_WINDOW: Duration = Duration::from_secs(3600);

/// Регистраций push-токена на пользователя за окно. Клиент делает это редко —
/// при входе и когда FCM сам обновит токен, — а вот запись в базу дешёвая
/// ровно настолько, чтобы ей злоупотребить.
pub const PUSH_TOKEN_LIMIT: usize = 20;
pub const PUSH_TOKEN_WINDOW: Duration = Duration::from_secs(3600);

/// Потолок времени на один запрос к Google (OAuth и отправка пуша). Без него
/// зависший ответ держит поток блокирующего пула, а звонок — гудки.
pub const FCM_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Насколько раньше срока сервер считает OAuth-токен протухшим. Запас нужен
/// на дорогу до Google и расхождение часов.
pub const OAUTH_TOKEN_SLACK: Duration = Duration::from_secs(60);

/// Сколько argon2 считается одновременно. Каждый — десятки миллисекунд и 19 МБ;
/// без потолка поток входов и регистраций выедает и CPU, и память (блокирующий
/// пул tokio по умолчанию до 512 потоков).
pub const PASSWORD_HASH_CONCURRENCY: usize = 8;

/// Сколько запрос готов ждать своей очереди на argon2, прежде чем получить 503.
///
/// Одного семафора мало: он ограничивает счёт, но не очередь к нему. Лимит
/// входа привязан к логину и обходится ротацией логинов, так что поток
/// запросов выстраивает очередь неограниченной длины, и живые пользователи
/// ждут в ней наравне с перебором. Явный отказ честнее: клиент повторит,
/// а сервер не копит работу, за которой уже никто не придёт.
pub const HASH_WAIT_MAX: Duration = Duration::from_secs(5);

/// Потолок времени на один HTTP-запрос. WebSocket не в счёт: `/ws` живёт
/// часами, и таймаут на него не вешается.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Потолок тела HTTP-запроса. Здесь ходят только короткие JSON'ы (вход,
/// регистрация, номер), а SDP летит через WebSocket и меряется отдельно.
/// Умолчание axum — 2 МБ, и на ручке, за которой стоит argon2, это перебор.
pub const MAX_BODY_BYTES: usize = 16 * 1024;

/// §13: жёсткие лимиты, не выносимые в конфиг.
pub const MAX_SDP_BYTES: usize = 32 * 1024;
pub const MAX_CANDIDATE_BYTES: usize = 1024;
/// invite'ов от одного пользователя в минуту.
pub const INVITE_RATE_LIMIT: usize = 10;
pub const INVITE_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Ссылок-приглашений, которые пользователь выпускает сам (`POST
/// /me/invites`), за окно. Не путать с [`INVITE_RATE_LIMIT`] — тот про
/// звонки (`invite` в сигналинге), этот — про регистрацию новых людей.
pub const INVITE_CREATE_LIMIT: usize = 100;
pub const INVITE_CREATE_WINDOW: Duration = Duration::from_secs(3600);
/// Срок действия приглашения, выпущенного пользователем самостоятельно —
/// тот же, что у `justcallctl invite create` по умолчанию.
pub const SELF_INVITE_TTL_SECS: u64 = 48 * 3600;
/// сообщений от одного соединения за окно.
pub const MSG_RATE_LIMIT: usize = 100;
pub const MSG_RATE_WINDOW: Duration = Duration::from_secs(10);
/// Сколько раз соединение может превысить лимит сообщений, прежде чем его закроют.
pub const MSG_RATE_STRIKES: u32 = 3;

fn secs(v: u64) -> Duration {
    Duration::from_secs(v)
}

fn required(key: &'static str) -> Result<String, ConfigError> {
    optional(key).ok_or(ConfigError::Missing { key })
}

/// Пустая строка равнозначна отсутствию: `KEY=` в .env — это «не задано».
fn optional(key: &'static str) -> Option<String> {
    match env::var(key) {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_owned()),
        _ => None,
    }
}

/// Булев флаг: `1`, `true`, `yes`, `on` — включено, всё остальное отвергается.
/// Молча считать опечатку выключенным флагом можно, но включённым — нельзя,
/// а угадывать, что имелось в виду, — тем более.
fn flag(key: &'static str) -> Result<bool, ConfigError> {
    match optional(key) {
        None => Ok(false),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            other => Err(ConfigError::Invalid {
                key,
                msg: format!("ожидается true или false, получено {other:?}"),
            }),
        },
    }
}

/// Хост из `PUBLIC_URL` без схемы, порта и пути — запасное имя сервера,
/// когда `SERVER_NAME` не задан явно.
fn derive_server_name(public_url: &str) -> String {
    let without_scheme = public_url
        .split_once("://")
        .map_or(public_url, |(_, rest)| rest);
    without_scheme
        .split(['/', ':'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost")
        .to_owned()
}

fn parse_or<T>(key: &'static str, default: &str) -> Result<T, ConfigError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    let raw = env::var(key).unwrap_or_else(|_| default.to_owned());
    let raw = raw.trim();
    raw.parse::<T>().map_err(|e| ConfigError::Invalid {
        key,
        msg: e.to_string(),
    })
}
