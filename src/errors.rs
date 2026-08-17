use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{key} is not set")]
    Missing { key: &'static str },
    #[error("{key} is invalid: {msg}")]
    Invalid { key: &'static str, msg: String },
}

/// Ошибки аутентификации и авторизации. Наружу они схлопываются до трёх
/// HTTP-кодов: причина неудачи клиенту не сообщается, иначе по ответам можно
/// перебирать логины.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("missing credentials")]
    MissingToken,
    #[error("invalid login or password")]
    BadCredentials,
    #[error("invalid token")]
    InvalidToken,
    #[error("token expired")]
    Expired,
    #[error("user is disabled")]
    Disabled,
    #[error("admin role required")]
    Forbidden,
    #[error("internal error")]
    Internal,
}

impl AuthError {
    fn status(self) -> StatusCode {
        match self {
            AuthError::Forbidden => StatusCode::FORBIDDEN,
            AuthError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::UNAUTHORIZED,
        }
    }

    fn code(self) -> &'static str {
        match self {
            AuthError::Forbidden => "forbidden",
            AuthError::Internal => "server_error",
            AuthError::Expired => "token_expired",
            _ => "unauthorized",
        }
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        // `token_expired` отделён от `unauthorized` намеренно: клиенту нужно
        // знать, что достаточно обновить токен, а не спрашивать пароль заново.
        api_error(self.status(), self.code(), self.to_string())
    }
}

/// Ошибки HTTP-API поверх аутентификации.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error("{0}")]
    BadRequest(String),
    #[error("too many attempts")]
    RateLimited,
    #[error("internal error")]
    Internal,
    /// Ответ с собственным кодом: приглашения различают «нет такого»,
    /// «использовано», «отозвано» и «истекло», и клиенту это нужно различать.
    #[error("{message}")]
    Custom {
        status: u16,
        code: &'static str,
        message: String,
    },
}

impl ApiError {
    pub fn custom(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiError::Custom {
            status: status.as_u16(),
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Auth(err) => err.into_response(),
            ApiError::BadRequest(msg) => api_error(StatusCode::BAD_REQUEST, "bad_request", msg),
            ApiError::Custom {
                status,
                code,
                message,
            } => api_error(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                code,
                message,
            ),
            ApiError::RateLimited => api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many attempts, try again later".to_owned(),
            ),
            ApiError::Internal => api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "internal error".to_owned(),
            ),
        }
    }
}

fn api_error(status: StatusCode, code: &'static str, message: String) -> Response {
    (status, Json(json!({ "code": code, "message": message }))).into_response()
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("cannot access {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("database error in {path}: {source}")]
    Db {
        path: String,
        #[source]
        source: rusqlite::Error,
    },
    #[error("cannot parse {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("{path} has schema version {found}, this build understands {expected}")]
    Version {
        path: String,
        found: u32,
        expected: u32,
    },
    #[error("user {user} already exists")]
    AlreadyExists { user: String },
    #[error("an admin already exists: only one admin is allowed, and it stays the only one")]
    AdminAlreadyExists,
    #[error(
        "{path} already has {count} admins; demote all but one with `justcallctl user role \
         <login> user` before this build, which allows only one"
    )]
    TooManyAdmins { path: String, count: usize },
    #[error("no such user: {user}")]
    NoSuchUser { user: String },
    #[error("password is too weak: {msg}")]
    WeakPassword { msg: String },
    #[error("this number belongs to another account")]
    PhoneTaken,
    #[error("a contact list holds at most {max} numbers")]
    TooManyContacts { max: usize },
    #[error("password hashing failed: {0}")]
    Hash(String),
    #[error("{path} is locked by another process")]
    Locked { path: String },
    #[error("no such invite: {id}")]
    NoSuchInvite { id: String },
    #[error("invite id {id} matches more than one invite")]
    AmbiguousInvite { id: String },
    #[error("invite has already been used")]
    InviteUsed,
    #[error("invite has been revoked")]
    InviteRevoked,
    #[error("invite has expired")]
    InviteExpired,
}
