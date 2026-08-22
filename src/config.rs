//! Reading and validating the configuration (§3).
//!
//! Every timeout lives here and only here — they have to be tuned when
//! debugging on mobile networks.

use std::env;
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use crate::errors::ConfigError;
use crate::secrets;
use crate::store::{self, Store};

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
    /// The JWT signing key. Never handed out, never written to the logs.
    pub jwt_secret: String,
    pub jwt_ttl_secs: u64,
    /// The file for `/.well-known/assetlinks.json` (Android App Links). While
    /// there is no app it is `None`, and the endpoint answers 404.
    pub assetlinks_file: Option<String>,
    /// The debug page at `/` and accepting the token in `?token=`.
    ///
    /// **Off** by default: both are for the developer only. The page is a full
    /// signalling console, and a token in the query settles in the access logs
    /// of the reverse proxy and in browser history. A production client sets
    /// `Authorization: Bearer` and needs none of this.
    ///
    /// The flag does not touch `/i`: an invite link is a production endpoint.
    pub debug_ui: bool,
    /// The external address of the server: invite links are built from it, both
    /// in `justcallctl` and in `POST /me/invites`. Assembled from `DOMAIN`
    /// (see [`public_url_from`]); it has no variable of its own.
    pub public_url: String,
    /// The domain name of the server as `GET /server-info` shows it.
    /// Derived from `DOMAIN` by default.
    pub server_name: String,
    /// The human-readable server name — what the client shows to the user.
    pub display_name: String,
    /// How the client labels the server administrator.
    pub admin_display_name: String,
    /// Where to write to the admin (telegram, email…). `None` when unset.
    pub admin_contact: Option<String>,
    /// The lowest client version the server still serves: the app uses it to
    /// decide whether it is time to offer an update.
    pub min_client_version: u32,
}

impl Config {
    /// `env_file` is where dotenvy took the variables from: that is also where
    /// a missing `TURN_SECRET` is appended (see [`crate::secrets`]).
    ///
    /// `store` is already open because the signing key may have to be read from
    /// it — hence [`users_db_from_env`], which the caller uses to get there.
    pub fn from_env(env_file: Option<&Path>, store: &Store) -> Result<Self, ConfigError> {
        let bind_addr: SocketAddr = parse_or("BIND_ADDR", "0.0.0.0:8080")?;

        // Missing secrets are generated and saved — otherwise the first start
        // demands two made-up keys, and the most common outcome of that demand
        // is a copy-paste from the example.
        let mut generated: Vec<(&'static str, String)> = Vec::new();
        let turn_secret = optional("TURN_SECRET").unwrap_or_else(|| {
            let value = secrets::generate();
            generated.push(("TURN_SECRET", value.clone()));
            value
        });

        let turn_ttl_secs: u64 = parse_or("TURN_TTL_SECS", "21600")?;
        if turn_ttl_secs < 3600 {
            // §8: the TTL has to comfortably outlast the longest possible call.
            tracing::warn!(
                turn_ttl_secs,
                "TURN_TTL_SECS below 1h is risky: coturn allocation refresh may fail mid-call"
            );
        }

        // The signing key decides who is still signed in after a restart, so it
        // is the one secret that never goes to the env file. Under docker that
        // file would be written inside the container, and the next `up -d`
        // recreates the container and throws it away: a fresh key, every issued
        // token void, everybody signed out. The database sits on the data volume
        // and survives.
        let jwt_secret = match optional("JWT_SECRET") {
            Some(value) => {
                if value.len() < MIN_JWT_SECRET_LEN {
                    // HS256 with a short key is brute-forced offline from a single
                    // intercepted token: that is a start-up error, not a warning.
                    return Err(ConfigError::Invalid {
                        key: "JWT_SECRET",
                        msg: format!("must be at least {MIN_JWT_SECRET_LEN} characters"),
                    });
                }
                tracing::info!("JWT_SECRET taken from the environment");
                value
            }
            None => {
                let value = store
                    .secret_or_create(store::JWT_SECRET_KEY, secrets::generate)
                    .map_err(|err| ConfigError::Invalid {
                        key: "JWT_SECRET",
                        msg: format!("cannot keep a generated signing key in the database: {err}"),
                    })?;
                tracing::info!(
                    "JWT_SECRET was not set; the signing key kept in the database is used.                      Sessions survive a restart. Setting JWT_SECRET in the environment                      takes precedence and signs everybody out once"
                );
                value
            }
        };

        if !generated.is_empty() {
            secrets::announce_and_persist(env_file, &generated);
        }

        // One domain for everything: invite links, the server name, the relay
        // addresses. Nothing left to drift apart.
        let domain = optional("DOMAIN").unwrap_or_else(|| DEFAULT_DOMAIN.into());
        let public_url = public_url_from(&domain);
        let host = derive_server_name(&public_url);
        let server_name = optional("SERVER_NAME").unwrap_or_else(|| host.clone());

        // The default relay is the same host: the coturn from docker-compose sits
        // right next to it. A standalone TURN server is set explicitly.
        let turn_urls: Vec<String> = match optional("TURN_URLS") {
            Some(raw) => {
                let urls: Vec<String> = raw
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if urls.is_empty() {
                    return Err(ConfigError::Invalid {
                        key: "TURN_URLS",
                        msg: "no urls after parsing".into(),
                    });
                }
                urls
            }
            None => default_turn_urls(&host),
        };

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
            users_db: users_db_from_env(),
            assetlinks_file: optional("ASSETLINKS_FILE"),
            debug_ui: flag("DEBUG_UI")?,
            public_url: public_url.clone(),
            server_name: server_name.clone(),
            display_name: optional("DISPLAY_NAME").unwrap_or_else(|| server_name.clone()),
            admin_display_name: optional("ADMIN_DISPLAY_NAME").unwrap_or_else(|| "admin".into()),
            admin_contact: optional("ADMIN_CONTACT"),
            min_client_version: parse_or("MIN_CLIENT_VERSION", "1")?,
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
    /// Defaults for the unit tests; no network is brought up.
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
        }
    }
}

/// The default path shared by the server and `justcallctl`.
pub const DEFAULT_USERS_DB: &str = "./users.db";

/// Where the user database lives.
///
/// Read on its own because the store is opened **before** the rest of the
/// config: without `JWT_SECRET` in the environment the signing key comes out of
/// the database, and [`Config::from_env`] needs the store to ask.
pub fn users_db_from_env() -> String {
    env::var("USERS_DB").unwrap_or_else(|_| DEFAULT_USERS_DB.into())
}

/// 256 bits of entropy for HS256; in characters, with room to spare.
pub const MIN_JWT_SECRET_LEN: usize = 32;

/// Sign-in attempts per login per window. Per login, not per IP: behind a
/// reverse proxy every address looks the same, and it is the account that has
/// to be protected.
pub const LOGIN_RATE_LIMIT: usize = 10;
pub const LOGIN_RATE_WINDOW: Duration = Duration::from_secs(60);

/// Changes of one's own phone number per user per window.
///
/// A number taken by another account answers `phone_taken`, a free one answers
/// with success: either way the question "does this number have an account"
/// gets answered. Without a limit anyone signed in can walk a range of numbers
/// and obtain the list of subscribers — exactly what the mutual visibility rule
/// hides. People change their number once in a lifetime, so five an hour pinch
/// nobody but the one enumerating.
pub const PHONE_CHANGE_LIMIT: usize = 5;
pub const PHONE_CHANGE_WINDOW: Duration = Duration::from_secs(3600);

/// How many argon2 hashes run at once. Each is tens of milliseconds and 19 MB;
/// without a ceiling a stream of sign-ins and registrations eats both CPU and
/// memory (tokio's blocking pool goes up to 512 threads by default).
pub const PASSWORD_HASH_CONCURRENCY: usize = 8;

/// How long a request waits its turn for argon2 before getting a 503.
///
/// A semaphore alone is not enough: it bounds the count, not the queue for it.
/// The sign-in limit is per login and is worked around by rotating logins, so a
/// stream of requests builds an unbounded queue and real users wait in it next
/// to the brute force. An explicit refusal is more honest: the client retries and
/// the server does not pile up work nobody will come back for.
pub const HASH_WAIT_MAX: Duration = Duration::from_secs(5);

/// The time ceiling for a single HTTP request. WebSockets do not count: `/ws`
/// lives for hours and gets no timeout.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// The HTTP request body ceiling. Only short JSON bodies travel here (sign-in,
/// registration, phone number); SDP goes over the WebSocket and is measured
/// separately. The axum default is 2 MB, which is too much for an endpoint with
/// argon2 behind it.
pub const MAX_BODY_BYTES: usize = 16 * 1024;

/// §13: hard limits, not exposed to the config.
pub const MAX_SDP_BYTES: usize = 32 * 1024;
pub const MAX_CANDIDATE_BYTES: usize = 1024;
/// invites from one user per minute.
pub const INVITE_RATE_LIMIT: usize = 10;
pub const INVITE_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Invite links a user issues on their own (`POST /me/invites`) per window. Not
/// to be confused with [`INVITE_RATE_LIMIT`] — that one is about calls (`invite`
/// in the signalling), this one about registering new people.
pub const INVITE_CREATE_LIMIT: usize = 100;
pub const INVITE_CREATE_WINDOW: Duration = Duration::from_secs(3600);
/// The lifetime of an invite a user issued themselves — the same as the default
/// of `justcallctl invite create`.
pub const SELF_INVITE_TTL_SECS: u64 = 48 * 3600;
/// messages from one connection per window.
pub const MSG_RATE_LIMIT: usize = 100;
pub const MSG_RATE_WINDOW: Duration = Duration::from_secs(10);
/// How many times a connection may exceed the message limit before it is closed.
pub const MSG_RATE_STRIKES: u32 = 3;

fn secs(v: u64) -> Duration {
    Duration::from_secs(v)
}

/// An empty string is the same as absence: `KEY=` in .env means "not set".
fn optional(key: &'static str) -> Option<String> {
    match env::var(key) {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_owned()),
        _ => None,
    }
}

/// A boolean flag: `1`, `true`, `yes`, `on` mean on, everything else is rejected.
/// Silently reading a typo as off would be tolerable, as on would not, and
/// guessing what was meant is worse still.
fn flag(key: &'static str) -> Result<bool, ConfigError> {
    match optional(key) {
        None => Ok(false),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            other => Err(ConfigError::Invalid {
                key,
                msg: format!("expected true or false, got {other:?}"),
            }),
        },
    }
}

/// `DOMAIN` when nobody set it: the server comes up locally and the links point
/// where the developer's client is looking.
pub const DEFAULT_DOMAIN: &str = "http://127.0.0.1:8080";

/// The external address of the server from `DOMAIN`. A bare name is a domain
/// behind TLS (`call.example.com` → `https://call.example.com`); a scheme is
/// spelled out only where there is no TLS, i.e. during development
/// (`DOMAIN=http://127.0.0.1:8080`).
pub fn public_url_from(domain: &str) -> String {
    let domain = domain.trim().trim_end_matches('/');
    if domain.contains("://") {
        domain.to_owned()
    } else {
        format!("https://{domain}")
    }
}

/// The relay addresses when `TURN_URLS` is unset: the coturn from
/// `docker-compose.yml` listens on 3478 on the same host. The TCP variant is for
/// networks that block UDP; the relay has no TLS and needs none: DTLS-SRTP
/// encrypts the media itself.
fn default_turn_urls(host: &str) -> Vec<String> {
    vec![
        format!("turn:{host}:3478"),
        format!("turn:{host}:3478?transport=tcp"),
    ]
}

/// The host of the external address without scheme, port or path — the fallback
/// server name when `SERVER_NAME` is not set explicitly.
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
