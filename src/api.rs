//! The HTTP API: sign-in, token refresh, registration by invite, the subscriber
//! directory and the admin views.
//!
//! The admin API is **read-only**. Invites can be issued both by `justcallctl`
//! (no network, any role) and by the server itself through `POST /me/invites`
//! (anyone signed in, the role is always `user`) — that is how the members of a
//! home calling app invite each other without pestering the administrator over
//! every little thing.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post, put};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::auth::{Identity, UserId, authenticate, issue};
use crate::config::{
    HASH_WAIT_MAX, INVITE_CREATE_LIMIT, INVITE_CREATE_WINDOW, LOGIN_RATE_LIMIT, LOGIN_RATE_WINDOW,
    PHONE_CHANGE_LIMIT, PHONE_CHANGE_WINDOW, PUSH_TOKEN_LIMIT, PUSH_TOKEN_WINDOW,
    SELF_INVITE_TTL_SECS,
};
use crate::errors::{ApiError, AuthError, StoreError};
use crate::proto::{CallId, CallStatus};
use crate::store::{self, MAX_PUSH_TOKEN_LEN, Phone, Platform, Role, Store, Verdict};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/refresh", post(refresh))
        .route("/server-info", get(server_info))
        .route("/invites/check", post(invite_check))
        .route("/invites/redeem", post(invite_redeem))
        .route("/me/invites", post(create_invite))
        .route("/me", get(me))
        .route("/me/phone", put(set_phone))
        .route("/me/contacts", get(contacts))
        .route("/me/contacts", post(add_contact))
        .route("/me/contacts", delete(remove_contact))
        .route("/me/push-token", post(set_push_token))
        .route("/me/push-token", delete(remove_push_token))
        .route("/users", get(directory))
        .route("/admin/users", get(admin_users))
        .route("/admin/calls", get(admin_calls))
}

// ------------------------------------------------------------------ /auth/*

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub login: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenResponse {
    pub token: String,
    pub expires_in: u64,
    pub user_id: UserId,
    pub role: Role,
}

async fn login(
    State(app): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let user = UserId::new(req.login)
        .map_err(|msg| ApiError::BadRequest(format!("invalid login: {msg}")))?;

    if !app.limiter.allow(user.as_str()) {
        tracing::warn!(%user, "login rate limit exceeded");
        return Err(ApiError::RateLimited);
    }

    // argon2 takes tens of milliseconds — work for the blocking pool, otherwise
    // it stands in the way of a runtime worker thread.
    let store = Arc::clone(&app.users);
    let subject = user.clone();
    let password = req.password;
    let verdict = hashing(&app, move || store.verify(&subject, &password)).await?;

    let credentials = match verdict {
        Verdict::Ok(credentials) => credentials,
        Verdict::Disabled => {
            tracing::warn!(%user, "login by a disabled user");
            return Err(AuthError::BadCredentials.into());
        }
        Verdict::BadCredentials => {
            tracing::info!(%user, "failed login");
            return Err(AuthError::BadCredentials.into());
        }
    };

    app.limiter.reset(user.as_str());
    let (token, expires_in) = issue(&app.cfg, &user, credentials)?;
    tracing::info!(%user, role = credentials.role.as_str(), "login");
    Ok(Json(TokenResponse {
        token,
        expires_in,
        user_id: user,
        role: credentials.role,
    }))
}

/// Extends a session using a still-valid token: no need to ask for the password.
/// An expired token is not extended — that is where revoking access takes effect.
async fn refresh(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TokenResponse>, ApiError> {
    let identity = authenticate(&app.cfg, &app.users, &headers, None).await?;
    let (token, expires_in) = issue(&app.cfg, &identity.user, identity.credentials)?;
    Ok(Json(TokenResponse {
        token,
        expires_in,
        user_id: identity.user,
        role: identity.credentials.role,
    }))
}

// ------------------------------------------------------------- /server-info

/// The server name, the display name, the admin contact and the minimum client
/// version — for signed-in users only. `login` without a password gets nowhere,
/// and this endpoint is not on the sign-in screen yet; the client learns the
/// version and the contact right after signing in and keeps them on the "about
/// the server" screen.
///
/// The fields are served in `snake_case`, not in the API-wide `camelCase`: that
/// is what the client calls them.
async fn server_info(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authenticate(&app.cfg, &app.users, &headers, None).await?;
    Ok(Json(serde_json::json!({
        "server_name": app.cfg.server_name,
        "display_name": app.cfg.display_name,
        "admin_display_name": app.cfg.admin_display_name,
        "admin_contact": app.cfg.admin_contact,
        "min_client_version": app.cfg.min_client_version,
        // §14: can the server wake an offline subscriber by push. `false` leaves
        // the client a permanent connection, otherwise it cannot be reached.
        "fcm_supported": app.cfg.fcm.is_some(),
    })))
}

// ---------------------------------------------------------------- /invites/*

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCheckRequest {
    pub token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCheckResponse {
    pub valid: bool,
    pub expires_at: u64,
    /// The role the registering user will get.
    pub role: Role,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedeemRequest {
    pub token: String,
    pub login: String,
    pub password: String,
}

/// The invite token travels **in the body**, not in the path: that way it does
/// not settle in proxy access logs, browser history and `Referer`.
async fn invite_check(
    State(app): State<AppState>,
    Json(req): Json<InviteCheckRequest>,
) -> Result<Json<InviteCheckResponse>, ApiError> {
    let token = req.token;
    let invite = store_task(&app, move |store| store.check_invite(&token))
        .await?
        .map_err(invite_error)?;
    Ok(Json(InviteCheckResponse {
        valid: true,
        expires_at: invite.expires_at,
        role: invite.role,
    }))
}

/// Registration: creates the account and returns a token right away — a separate
/// sign-in after registering would be a step for nothing.
async fn invite_redeem(
    State(app): State<AppState>,
    Json(req): Json<RedeemRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let user = UserId::new(req.login)
        .map_err(|msg| ApiError::BadRequest(format!("invalid login: {msg}")))?;

    // The limit is per invite, not per login: there is nothing to brute-force
    // here (256 bits), we guard against a stream of costly argon2 on one link.
    let key = format!("invite:{}", store::invite_id(&req.token));
    if !app.limiter.allow(&key) {
        return Err(ApiError::RateLimited);
    }

    let store = Arc::clone(&app.users);
    let subject = user.clone();
    let token = req.token;
    let password = req.password;
    let credentials = hashing(&app, move || {
        store.redeem_invite(&token, subject, &password)
    })
    .await?
    .map_err(invite_error)?;

    app.limiter.reset(&key);
    let (jwt, expires_in) = issue(&app.cfg, &user, credentials)?;
    tracing::info!(%user, role = credentials.role.as_str(), "registered by invite");
    Ok(Json(TokenResponse {
        token: jwt,
        expires_in,
        user_id: user,
        role: credentials.role,
    }))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCreateResponse {
    /// The whole link, token in the fragment — as in `justcallctl`, it cannot be
    /// shown twice: only the SHA-256 stays in the database.
    pub url: String,
    pub expires_at: u64,
    /// Always `user` — a self-issued invite grants no administrator role, that
    /// remains `justcallctl` territory.
    pub role: Role,
}

/// A user invites somebody themselves — no administrator, no `justcallctl`.
///
/// The role of whoever registers is always `user`, regardless of the role of the
/// issuer: otherwise anyone signed in would have a way to mint administrators.
/// The lifetime is fixed ([`SELF_INVITE_TTL_SECS`]) — this is a standalone
/// "invite a friend" feature, not a replacement for
/// `justcallctl invite create --ttl`.
async fn create_invite(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<InviteCreateResponse>, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;

    if !app.limiter.allow_with(
        &format!("invite-create:{}", me.user),
        INVITE_CREATE_LIMIT,
        INVITE_CREATE_WINDOW,
    ) {
        tracing::warn!(user = %me.user, "invite creation rate limit exceeded");
        return Err(ApiError::RateLimited);
    }

    let by = me.user.clone();
    let token = store_task(&app, move |store| {
        store.create_invite(&by, Role::User, SELF_INVITE_TTL_SECS)
    })
    .await?
    .map_err(store_error)?;

    tracing::info!(user = %me.user, "self-service invite issued");
    Ok(Json(InviteCreateResponse {
        url: format!("{}/i#{token}", app.cfg.public_url),
        expires_at: crate::auth::now_unix() + SELF_INVITE_TTL_SECS,
        role: Role::User,
    }))
}

/// A read error from the database: a 500 or a 503 goes out, but no details.
fn store_error(err: StoreError) -> ApiError {
    match err {
        StoreError::Locked { .. } => ApiError::custom(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_busy",
            "the store is busy, try again",
        ),
        other => {
            tracing::error!(%other, "store query failed");
            ApiError::Internal
        }
    }
}

/// Every reason for refusal gets its own code: the client has to tell "the link
/// is broken", "already used" and "login taken" apart — different screens.
fn invite_error(err: StoreError) -> ApiError {
    use StatusCode as S;
    match err {
        StoreError::NoSuchInvite { .. } => {
            ApiError::custom(S::NOT_FOUND, "invite_invalid", "the link is not valid")
        }
        StoreError::InviteUsed => ApiError::custom(
            S::GONE,
            "invite_used",
            "somebody has already registered through this link",
        ),
        StoreError::InviteRevoked => ApiError::custom(
            S::GONE,
            "invite_revoked",
            "the link was revoked by an administrator",
        ),
        StoreError::InviteExpired => {
            ApiError::custom(S::GONE, "invite_expired", "the link has expired")
        }
        StoreError::AlreadyExists { user } => ApiError::custom(
            S::CONFLICT,
            "login_taken",
            format!("the login {user} is taken"),
        ),
        StoreError::WeakPassword { msg } => {
            ApiError::custom(S::BAD_REQUEST, "weak_password", format!("password: {msg}"))
        }
        // An admin invite issued just in case: while it waited, an administrator
        // appeared by another route. There is still exactly one of them.
        StoreError::AdminAlreadyExists => ApiError::custom(
            S::CONFLICT,
            "admin_exists",
            "an administrator is already appointed, the invite is no longer usable",
        ),
        StoreError::Locked { .. } => ApiError::custom(
            S::SERVICE_UNAVAILABLE,
            "store_busy",
            "the store is busy, try again",
        ),
        other => {
            tracing::error!(%other, "invite operation failed");
            ApiError::Internal
        }
    }
}

/// Expensive password work — behind a semaphore, with a ceiling on waiting and
/// in the blocking pool.
///
/// One argon2 costs tens of milliseconds and 19 MB; without a cap a stream of
/// sign-in or registration requests spreads the server thin over memory and CPU,
/// and even non-existent logins compute a dummy hash.
///
/// A semaphore alone is not enough: it bounds the count, not the queue length.
/// Waiting forever means piling up work and making real users queue behind the
/// brute force, so after [`HASH_WAIT_MAX`] a request gets an honest 503.
async fn hashing<T, F>(app: &AppState, work: F) -> Result<T, ApiError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let queue = tokio::time::timeout(HASH_WAIT_MAX, Arc::clone(&app.hashing).acquire_owned());
    let permit = match queue.await {
        Ok(Ok(permit)) => permit,
        // The semaphore is closed: that does not happen in a running server.
        Ok(Err(_)) => return Err(ApiError::Internal),
        Err(_) => {
            tracing::warn!("password hashing queue is saturated, shedding a request");
            return Err(ApiError::custom(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_busy",
                "the server is overloaded, try again",
            ));
        }
    };
    tokio::task::spawn_blocking(move || {
        let out = work();
        drop(permit);
        out
    })
    .await
    .map_err(|err| {
        tracing::error!(%err, "password hashing task failed");
        ApiError::Internal
    })
}

/// A store query — also in the blocking pool.
///
/// There is one SQLite connection, behind a mutex, and on a busy database
/// (`justcallctl` is writing) the wait reaches `BUSY_TIMEOUT`. On a runtime
/// worker thread such a wait stalls not one request but every connection that
/// thread happens to hold.
async fn store_task<T, F>(app: &AppState, work: F) -> Result<T, ApiError>
where
    F: FnOnce(&Store) -> T + Send + 'static,
    T: Send + 'static,
{
    let store = Arc::clone(&app.users);
    tokio::task::spawn_blocking(move || work(&store))
        .await
        .map_err(|err| {
            tracing::error!(%err, "store task failed");
            ApiError::Internal
        })
}

// ---------------------------------------------------------------------- /me

/// One's own account: what a person configures about themselves.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeResponse {
    pub user_id: UserId,
    pub role: Role,
    /// One's own number. `null` means unset, and then the directory is empty:
    /// nobody can add such a subscriber.
    pub phone: Option<Phone>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneRequest {
    /// `null` clears the number.
    pub phone: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactRequest {
    pub phone: String,
}

/// The number arrives as a string and is validated here, not in `Deserialize`:
/// a parser refusal would miss the common error format — a 422 with no `code`.
fn phone(raw: &str) -> Result<Phone, ApiError> {
    Phone::new(raw).map_err(|msg| ApiError::BadRequest(format!("invalid phone: {msg}")))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactsResponse {
    pub count: usize,
    /// The numbers as the owner of the address book sees them — with no hint of
    /// whether a number has an account behind it. Otherwise the address book
    /// would become a way to check whether a person is registered.
    pub contacts: Vec<Phone>,
    /// Whether this request changed the list: the number may have been added before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
}

async fn me(State(app): State<AppState>, headers: HeaderMap) -> Result<Json<MeResponse>, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;
    profile(&app, me).await
}

/// A number is written down **on trust**: no SMS, no call, no code. A number
/// taken by another account is the only refusal on the merits.
///
/// Hence the limit: an answer of "taken" or "accepted" tells equally well
/// whether the number has an account, which makes this endpoint a ready-made way
/// to enumerate the subscribers of the service. **Every** attempt counts, the
/// successful ones included (see [`PHONE_CHANGE_LIMIT`]).
async fn set_phone(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PhoneRequest>,
) -> Result<Json<MeResponse>, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;
    let number = req.phone.as_deref().map(phone).transpose()?;

    if !app.limiter.allow_with(
        &format!("phone:{}", me.user),
        PHONE_CHANGE_LIMIT,
        PHONE_CHANGE_WINDOW,
    ) {
        tracing::warn!(user = %me.user, "phone change rate limit exceeded");
        return Err(ApiError::RateLimited);
    }

    let user = me.user.clone();
    let value = number.clone();
    store_task(&app, move |store| store.set_phone(&user, value.as_ref()))
        .await?
        .map_err(phone_error)?;
    tracing::info!(user = %me.user, set = number.is_some(), "own phone number changed");
    profile(&app, me).await
}

async fn contacts(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ContactsResponse>, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;
    book(&app, &me.user, None).await
}

async fn add_contact(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ContactRequest>,
) -> Result<Json<ContactsResponse>, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;
    let user = me.user.clone();
    let number = phone(&req.phone)?;
    let added = store_task(&app, move |store| store.add_contact(&user, &number))
        .await?
        .map_err(phone_error)?;
    book(&app, &me.user, Some(added)).await
}

async fn remove_contact(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ContactRequest>,
) -> Result<Json<ContactsResponse>, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;
    let user = me.user.clone();
    let number = phone(&req.phone)?;
    let removed = store_task(&app, move |store| store.remove_contact(&user, &number))
        .await?
        .map_err(phone_error)?;
    book(&app, &me.user, Some(removed)).await
}

// --------------------------------------------------------- /me/push-token

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushTokenRequest {
    pub token: String,
    /// Where the token came from. `android` by default: there is no other client
    /// yet, and making it send an obvious field is pointless.
    #[serde(default = "default_platform")]
    pub platform: Platform,
}

fn default_platform() -> Platform {
    Platform::Android
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushTokenRemoval {
    pub token: String,
}

/// §14: where to send the wake-up when the subscriber is offline.
///
/// The token travels **in the body**, not in the path or the query — for the same
/// reason as an invite token: it has no business in proxy access logs.
///
/// This endpoint is where the app picks its mode. Registered a token — the server
/// wakes it by push; never registered one (or removed it) — the old way stays,
/// a permanent WebSocket connection.
async fn set_push_token(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PushTokenRequest>,
) -> Result<StatusCode, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;
    let token = push_token(&req.token)?;

    if !app.limiter.allow_with(
        &format!("push:{}", me.user),
        PUSH_TOKEN_LIMIT,
        PUSH_TOKEN_WINDOW,
    ) {
        tracing::warn!(user = %me.user, "push token rate limit exceeded");
        return Err(ApiError::RateLimited);
    }

    let user = me.user.clone();
    let platform = req.platform;
    store_task(&app, move |store| {
        store.set_push_token(&user, &token, platform)
    })
    .await?
    .map_err(|err| match err {
        // The account was deleted between authentication and the write — the same
        // situation as in `profile`, and the same answer.
        StoreError::NoSuchUser { .. } => AuthError::InvalidToken.into(),
        other => store_error(other),
    })?;

    tracing::info!(user = %me.user, platform = platform.as_str(), "push token registered");
    Ok(StatusCode::NO_CONTENT)
}

/// Removing the token on sign-out: from that moment the phone is no longer woken.
/// An unknown token is a success too: the endpoint is idempotent, and "no such
/// token" must not reveal whose it was.
async fn remove_push_token(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PushTokenRemoval>,
) -> Result<StatusCode, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;
    let token = push_token(&req.token)?;

    let user = me.user.clone();
    let removed = store_task(&app, move |store| store.delete_push_token(&user, &token))
        .await?
        .map_err(store_error)?;

    if removed {
        tracing::info!(user = %me.user, "push token removed");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The server does not interpret the token — it presents it to FCM as is. The
/// only check is that it looks like a token at all: a non-empty printable string
/// of a sane length. Google sifts out the rest.
fn push_token(raw: &str) -> Result<String, ApiError> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(ApiError::BadRequest("push token is empty".into()));
    }
    if token.len() > MAX_PUSH_TOKEN_LEN {
        return Err(ApiError::BadRequest(format!(
            "push token is longer than {MAX_PUSH_TOKEN_LEN} bytes"
        )));
    }
    if let Some(bad) = token.chars().find(|c| !c.is_ascii_graphic()) {
        return Err(ApiError::BadRequest(format!(
            "push token contains an invalid character {bad:?}"
        )));
    }
    Ok(token.to_owned())
}

async fn profile(app: &AppState, me: Identity) -> Result<Json<MeResponse>, ApiError> {
    let user = me.user.clone();
    let record = store_task(app, move |store| store.get(&user))
        .await?
        .map_err(store_error)?
        // The account was deleted between authentication and this request.
        .ok_or(AuthError::InvalidToken)?;
    Ok(Json(MeResponse {
        user_id: me.user,
        role: record.role,
        phone: record.phone,
    }))
}

async fn book(
    app: &AppState,
    user: &UserId,
    changed: Option<bool>,
) -> Result<Json<ContactsResponse>, ApiError> {
    let owner = user.clone();
    let contacts = store_task(app, move |store| store.contacts(&owner))
        .await?
        .map_err(store_error)?;
    Ok(Json(ContactsResponse {
        count: contacts.len(),
        contacts,
        changed,
    }))
}

fn phone_error(err: StoreError) -> ApiError {
    use StatusCode as S;
    match err {
        StoreError::PhoneTaken => ApiError::custom(
            S::CONFLICT,
            "phone_taken",
            "this number is already bound to another account",
        ),
        StoreError::TooManyContacts { max } => ApiError::custom(
            S::CONFLICT,
            "too_many_contacts",
            format!("a contact list holds no more than {max} numbers"),
        ),
        other => store_error(other),
    }
}

// ------------------------------------------------------------------- /users

/// Who can be called. Available to anyone signed in.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryResponse {
    pub count: usize,
    pub users: Vec<Contact>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Contact {
    pub user_id: UserId,
    /// The subscriber's number — the very one sitting in my contacts. It is also
    /// what ties a directory row to an entry in the address book.
    pub phone: Phone,
    /// Connected right now. For an offline subscriber `invite` returns `user_offline`.
    pub online: bool,
}

/// The subscriber directory: mutual contacts only — I added their number, they
/// added mine. No blocked users, and not myself either.
///
/// Busy state is not here and never will be. Otherwise two rows busy at the same
/// time would reveal that those two are talking to each other — precisely what
/// must not be visible. Whether a subscriber is busy the caller learns only by
/// trying to call: `error{busy}` in response to `invite`.
///
/// This is a **snapshot**, not a subscription: the server does not broadcast
/// presence changes. The client refreshes the list itself — when the contacts
/// `error{user_offline}`/`error{busy}`.
async fn directory(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DirectoryResponse>, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;

    let live = app.registry.users_snapshot().await;
    let by_id: HashMap<&UserId, &crate::registry::UserSnapshot> =
        live.iter().map(|u| (&u.user_id, u)).collect();

    let owner = me.user.clone();
    let users: Vec<Contact> = store_task(&app, move |store| store.mutual(&owner))
        .await?
        .map_err(store_error)?
        .into_iter()
        .map(|(user_id, phone)| Contact {
            online: by_id.get(&user_id).is_some_and(|u| u.online),
            user_id,
            phone,
        })
        .collect();

    Ok(Json(DirectoryResponse {
        count: users.len(),
        users,
    }))
}

// ----------------------------------------------------------------- /admin/*

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsersResponse {
    pub count: usize,
    pub online: usize,
    pub users: Vec<UserView>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserView {
    pub user_id: UserId,
    /// `None` means the user is connected but no longer in the store (deleted
    /// after the token was issued). An anomaly, and a visible one.
    pub role: Option<Role>,
    pub created_at: Option<u64>,
    pub disabled: bool,
    /// The subscriber's own number. Visible to the administrator only — an
    /// ordinary user sees other people's numbers only through their own directory.
    pub phone: Option<Phone>,
    pub online: bool,
    pub call_id: Option<CallId>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallsResponse {
    pub count: usize,
    pub calls: Vec<CallView>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallView {
    pub call_id: CallId,
    pub caller: UserId,
    pub callee: UserId,
    pub status: CallStatus,
    /// The unix time of `invite`, seconds.
    pub started_at: u64,
    /// Since `invite`: ringing plus conversation.
    pub age_ms: u64,
    /// The conversation only; `null` if media is not established yet.
    pub talk_ms: Option<u64>,
    pub caller_online: bool,
    pub callee_online: bool,
}

async fn admin_users(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<UsersResponse>, ApiError> {
    admin(&app, &headers).await?;

    let live = app.registry.users_snapshot().await;
    let by_id: HashMap<&UserId, &crate::registry::UserSnapshot> =
        live.iter().map(|u| (&u.user_id, u)).collect();

    let mut users: Vec<UserView> = store_task(&app, Store::list)
        .await?
        .map_err(store_error)?
        .into_iter()
        .map(|(user_id, record)| {
            let live = by_id.get(&user_id);
            UserView {
                role: Some(record.role),
                created_at: Some(record.created_at),
                disabled: record.disabled,
                phone: record.phone,
                online: live.is_some_and(|u| u.online),
                call_id: live.and_then(|u| u.call),
                user_id,
            }
        })
        .collect();

    let known: Vec<&UserId> = users.iter().map(|u| &u.user_id).collect();
    let orphans: Vec<UserView> = live
        .iter()
        .filter(|u| !known.contains(&&u.user_id))
        .map(|u| UserView {
            user_id: u.user_id.clone(),
            role: None,
            created_at: None,
            disabled: false,
            phone: None,
            online: u.online,
            call_id: u.call,
        })
        .collect();
    users.extend(orphans);
    users.sort_by(|a, b| a.user_id.cmp(&b.user_id));

    Ok(Json(UsersResponse {
        count: users.len(),
        online: users.iter().filter(|u| u.online).count(),
        users,
    }))
}

async fn admin_calls(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CallsResponse>, ApiError> {
    admin(&app, &headers).await?;

    let now = crate::auth::now_unix();
    let calls: Vec<CallView> = app
        .registry
        .calls_snapshot()
        .await
        .into_iter()
        .map(|c| CallView {
            call_id: c.call_id,
            caller: c.caller,
            callee: c.callee,
            status: c.status,
            started_at: now.saturating_sub(c.age.as_secs()),
            age_ms: c.age.as_millis() as u64,
            talk_ms: c.talk.map(|d| d.as_millis() as u64),
            caller_online: c.caller_online,
            callee_online: c.callee_online,
        })
        .collect();

    Ok(Json(CallsResponse {
        count: calls.len(),
        calls,
    }))
}

async fn admin(app: &AppState, headers: &HeaderMap) -> Result<Identity, ApiError> {
    let identity = authenticate(&app.cfg, &app.users, headers, None).await?;
    identity.require_admin()?;
    Ok(identity)
}

// ----------------------------------------------------------- sign-in limiting

/// How many keys we keep under observation at once.
const MAX_TRACKED_LOGINS: usize = 4096;

/// A sliding window of attempts per key: the login when signing in, the invite
/// identifier when registering (§13), the user when changing a phone number.
#[derive(Debug, Default)]
pub struct AttemptLimiter {
    attempts: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl AttemptLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// A sign-in or registration attempt: limit and window from §13.
    fn allow(&self, key: &str) -> bool {
        self.allow_with(key, LOGIN_RATE_LIMIT, LOGIN_RATE_WINDOW)
    }

    /// The same sliding window with a limit and window of its own: changing a
    /// number has different ones — five an hour against ten a minute.
    fn allow_with(&self, key: &str, limit: usize, window_span: Duration) -> bool {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().expect("login limiter mutex");

        // Enumerating non-existent logins must not blow the map up.
        if attempts.len() >= MAX_TRACKED_LOGINS {
            attempts.retain(|_, window| {
                window
                    .back()
                    .is_some_and(|last| now.duration_since(*last) < window_span)
            });
        }
        if attempts.len() >= MAX_TRACKED_LOGINS {
            // Nothing stale left — so a stream across many logins is under way.
            // We evict the oldest: a login actually being brute-forced has fresh
            // attempts, and its counter survives the eviction.
            let mut by_age: Vec<(String, Instant)> = attempts
                .iter()
                .filter_map(|(key, window)| window.back().map(|last| (key.clone(), *last)))
                .collect();
            by_age.sort_by_key(|(_, last)| *last);
            // We clear down to half the capacity so this is not done on every sign-in.
            for (key, _) in by_age.into_iter().take(MAX_TRACKED_LOGINS / 2) {
                attempts.remove(&key);
            }
        }

        let window = attempts.entry(key.to_owned()).or_default();
        while let Some(front) = window.front() {
            if now.duration_since(*front) >= window_span {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= limit {
            return false;
        }
        window.push_back(now);
        true
    }

    /// A successful sign-in resets the counter: the limit targets brute force, not
    /// a person who remembered their password on the fifth try.
    fn reset(&self, key: &str) {
        self.attempts
            .lock()
            .expect("login limiter mutex")
            .remove(key);
    }
}

#[cfg(test)]
mod tests;
