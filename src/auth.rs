//! §4: the single place that turns a request into a [`UserId`].
//!
//! The token is a JWT (HS256) signed with `JWT_SECRET`. It is self-contained:
//! checking the signature and the expiry needs no store lookup. We do look into
//! the store anyway — otherwise a blocked user would keep working until their
//! token ran out.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Deserializer, Serialize};

use crate::config::Config;
use crate::errors::AuthError;
use crate::store::{Credentials, Role, Store};

/// The user identifier, also the login: `[a-z0-9_-]{3,32}` (§2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct UserId(String);

impl UserId {
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let s: String = raw.into();
        if s.len() < 3 || s.len() > 32 {
            return Err("length must be 3..=32".into());
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err("allowed characters are [a-z0-9_-]".into());
        }
        Ok(UserId(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UserId {
    /// Through `pad`, not `write_str`: otherwise `{:<24}` in the table output of
    /// `justcallctl` silently does nothing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

/// An invalid `to` in `invite` is rejected while parsing JSON → `bad_request`.
impl<'de> Deserialize<'de> for UserId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        UserId::new(s).map_err(serde::de::Error::custom)
    }
}

// ----------------------------------------------------------------------- JWT

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// The login, i.e. the `UserId`.
    pub sub: String,
    pub role: Role,
    /// The password version at issue time. A mismatch with the store means the
    /// password was changed and the token is void. Tokens issued before the field
    /// existed have none: `default` = 0 matches the old records in the store.
    #[serde(default)]
    pub pv: u64,
    /// Issued at, unix time.
    pub iat: u64,
    /// Expires at, unix time. Checked by the library.
    pub exp: u64,
}

/// Who came in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub user: UserId,
    pub credentials: Credentials,
}

impl Identity {
    pub fn role(&self) -> Role {
        self.credentials.role
    }
}

impl Identity {
    pub fn require_admin(&self) -> Result<(), AuthError> {
        if self.credentials.role.is_admin() {
            Ok(())
        } else {
            Err(AuthError::Forbidden)
        }
    }
}

/// Returns the token and its lifetime in seconds.
pub fn issue(
    cfg: &Config,
    user: &UserId,
    credentials: Credentials,
) -> Result<(String, u64), AuthError> {
    let now = now_unix();
    let claims = Claims {
        sub: user.to_string(),
        role: credentials.role,
        pv: credentials.password_version,
        iat: now,
        exp: now + cfg.jwt_ttl_secs,
    };
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
    )
    .map_err(|err| {
        tracing::error!(%err, "failed to sign a token");
        AuthError::Internal
    })?;
    Ok((token, cfg.jwt_ttl_secs))
}

/// Signature and expiry only. [`identify`] is what checks the user exists.
pub fn verify(cfg: &Config, token: &str) -> Result<Claims, AuthError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_required_spec_claims(&["exp", "sub"]);
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(cfg.jwt_secret.as_bytes()),
        &validation,
    )
    .map(|data| data.claims)
    .map_err(|err| {
        use jsonwebtoken::errors::ErrorKind;
        match err.kind() {
            ErrorKind::ExpiredSignature => AuthError::Expired,
            _ => AuthError::InvalidToken,
        }
    })
}

/// The full path: token → signature → store → [`Identity`].
pub fn identify(cfg: &Config, store: &Arc<Store>, token: &str) -> Result<Identity, AuthError> {
    let claims = verify(cfg, token)?;
    let user = UserId::new(claims.sub).map_err(|_| AuthError::InvalidToken)?;

    let record = store.get(&user).map_err(|err| {
        tracing::error!(%user, %err, "cannot read the user record");
        AuthError::Internal
    })?;

    match record {
        // The user was deleted after the token was issued.
        None => Err(AuthError::InvalidToken),
        Some(record) if record.disabled => Err(AuthError::Disabled),
        // The password changed after the token was issued — so the old sessions
        // are void. Without this, changing a leaked password would achieve
        // nothing until the token expired.
        Some(record) if claims.pv != record.password_version => Err(AuthError::Expired),
        Some(record) => Ok(Identity {
            user,
            // The role comes from the store, not from the token: a demotion has
            // to take effect immediately.
            credentials: Credentials {
                role: record.role,
                password_version: record.password_version,
            },
        }),
    }
}

/// The token comes from `Authorization: Bearer <token>`, or — for debugging from
/// a browser, which cannot set headers on a WebSocket — from `?token=`.
pub fn bearer<'a>(headers: &'a HeaderMap, query_token: Option<&'a str>) -> Option<&'a str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .or_else(|| query_token.map(str::trim).filter(|t| !t.is_empty()))
}

/// Authenticating a request.
///
/// Async because [`identify`] reads SQLite: there is one connection, behind a
/// mutex, and on a busy database the wait reaches `BUSY_TIMEOUT`. On a runtime
/// worker thread that would block every other connection at once, and every
/// request comes through here — so the read moves to the blocking pool as a
/// whole, signature check included.
pub async fn authenticate(
    cfg: &Arc<Config>,
    store: &Arc<Store>,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<Identity, AuthError> {
    let token = bearer(headers, query_token)
        .ok_or(AuthError::MissingToken)?
        .to_owned();
    let cfg = Arc::clone(cfg);
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || identify(&cfg, &store, &token))
        .await
        .map_err(|err| {
            tracing::error!(%err, "authentication task failed");
            AuthError::Internal
        })?
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
