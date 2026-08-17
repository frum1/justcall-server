//! §4: единственное место, которое превращает запрос в [`UserId`].
//!
//! Токен — JWT (HS256), подписанный `JWT_SECRET`. Он самодостаточен: чтобы
//! проверить подпись и срок, ходить в хранилище не нужно. В хранилище мы всё
//! же заглядываем — иначе заблокированный пользователь работал бы до конца
//! срока своего токена.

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

/// Идентификатор пользователя, он же логин: `[a-z0-9_-]{3,32}` (§2).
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
    /// Через `pad`, а не `write_str`: иначе `{:<24}` в табличном выводе
    /// `justcallctl` молча не работает.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

/// Невалидный `to` в `invite` отсекается ещё на разборе JSON → `bad_request`.
impl<'de> Deserialize<'de> for UserId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        UserId::new(s).map_err(serde::de::Error::custom)
    }
}

// ----------------------------------------------------------------------- JWT

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// Логин он же `UserId`.
    pub sub: String,
    pub role: Role,
    /// Версия пароля на момент выдачи. Не совпала с хранилищем — пароль
    /// сменили, токен недействителен. У токенов, выданных до появления поля,
    /// его нет: `default` = 0 совпадает со старыми записями в хранилище.
    #[serde(default)]
    pub pv: u64,
    /// Выпущен, unix-время.
    pub iat: u64,
    /// Истекает, unix-время. Проверяется библиотекой.
    pub exp: u64,
}

/// Кто пришёл.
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

/// Возвращает токен и его срок жизни в секундах.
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

/// Только подпись и срок. Существование пользователя проверяет [`identify`].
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

/// Полный путь: токен → подпись → хранилище → [`Identity`].
pub fn identify(cfg: &Config, store: &Arc<Store>, token: &str) -> Result<Identity, AuthError> {
    let claims = verify(cfg, token)?;
    let user = UserId::new(claims.sub).map_err(|_| AuthError::InvalidToken)?;

    let record = store.get(&user).map_err(|err| {
        tracing::error!(%user, %err, "cannot read the user record");
        AuthError::Internal
    })?;

    match record {
        // Пользователь удалён после выдачи токена.
        None => Err(AuthError::InvalidToken),
        Some(record) if record.disabled => Err(AuthError::Disabled),
        // Пароль сменили после выдачи токена — значит, старые сессии
        // недействительны. Без этого смена утёкшего пароля не давала бы
        // ничего до конца срока жизни токена.
        Some(record) if claims.pv != record.password_version => Err(AuthError::Expired),
        Some(record) => Ok(Identity {
            user,
            // Роль берётся из хранилища, а не из токена: понижение прав
            // обязано действовать сразу.
            credentials: Credentials {
                role: record.role,
                password_version: record.password_version,
            },
        }),
    }
}

/// Токен берётся из `Authorization: Bearer <token>`, либо — для отладки из
/// браузера, который не умеет ставить заголовки на WebSocket — из `?token=`.
pub fn bearer<'a>(headers: &'a HeaderMap, query_token: Option<&'a str>) -> Option<&'a str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .or_else(|| query_token.map(str::trim).filter(|t| !t.is_empty()))
}

/// Аутентификация запроса.
///
/// Асинхронная, потому что [`identify`] читает SQLite: соединение одно, под
/// мьютексом, и при занятой базе ожидание доходит до `BUSY_TIMEOUT`. На
/// рабочем потоке рантайма это встаёт поперёк всех остальных соединений
/// сразу, а ходит сюда каждый запрос — поэтому чтение уезжает в блокирующий
/// пул целиком, вместе с проверкой подписи.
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
