//! HTTP-API: вход, обновление токена, регистрация по приглашению, справочник
//! абонентов и админские срезы.
//!
//! Админское API — **только чтение**. Приглашения умеет выпускать и
//! `justcallctl` (без сети, роль на выбор), и сам сервер через
//! `POST /me/invites` (любой вошедший, роль всегда `user`) — так участники
//! домашней звонилки зовут друг друга сами, не дёргая администратора по
//! каждому поводу.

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

    // argon2 считается десятки миллисекунд — это работа для блокирующего пула,
    // иначе она встаёт поперёк рабочего потока рантайма.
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

/// Продлевает сессию по ещё живому токену: пароль спрашивать не нужно.
/// Истёкший токен не продлевается — это точка, где отзыв доступа срабатывает.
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

/// Имя сервера, отображаемое имя, контакт администратора и минимальная
/// версия клиента — только для вошедших. `login` без пароля не пройдёт,
/// а этой ручки на экране логина ещё нет; версию и контакт клиент узнаёт
/// сразу после входа и держит на экране «о сервере».
///
/// Поля отдаются `snake_case`, не в общем для API `camelCase`: так их зовёт
/// клиент.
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
        // §14: умеет ли сервер будить офлайн-абонента пушем. `false` — клиенту
        // остаётся постоянное соединение, иначе до него просто не дозвонятся.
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
    /// Роль, которую получит зарегистрировавшийся.
    pub role: Role,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedeemRequest {
    pub token: String,
    pub login: String,
    pub password: String,
}

/// Токен приглашения передаётся **в теле**, а не в пути: так он не оседает
/// в access-логах прокси, в истории браузера и в `Referer`.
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

/// Регистрация: заводит учётку и сразу возвращает токен — отдельный вход после
/// регистрации был бы лишним шагом на ровном месте.
async fn invite_redeem(
    State(app): State<AppState>,
    Json(req): Json<RedeemRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let user = UserId::new(req.login)
        .map_err(|msg| ApiError::BadRequest(format!("invalid login: {msg}")))?;

    // Лимит на приглашение, а не на логин: перебирать тут нечего (256 бит),
    // защищаемся от потока дорогих argon2 по одной и той же ссылке.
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
    /// Ссылка целиком, с токеном в якоре — как и в `justcallctl`, показать
    /// её повторно нельзя: в базе остаётся только SHA-256.
    pub url: String,
    pub expires_at: u64,
    /// Всегда `user` — самостоятельно выпущенное приглашение не даёт роль
    /// администратора, это и дальше только `justcallctl`.
    pub role: Role,
}

/// Пользователь зовёт кого-то сам — без администратора и без `justcallctl`.
///
/// Роль зарегистрировавшегося всегда `user`, независимо от роли того, кто
/// выпустил ссылку: иначе любой вошедший получил бы способ наделать себе
/// администраторов. Срок жизни фиксированный ([`SELF_INVITE_TTL_SECS`]) —
/// это самостоятельная функция для «позвать знакомого», а не замена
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

/// Ошибка чтения из базы: наверх уходит 500 или 503, но не подробности.
fn store_error(err: StoreError) -> ApiError {
    match err {
        StoreError::Locked { .. } => ApiError::custom(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_busy",
            "хранилище занято, попробуйте ещё раз",
        ),
        other => {
            tracing::error!(%other, "store query failed");
            ApiError::Internal
        }
    }
}

/// Каждая причина отказа — свой код: клиенту нужно различать «ссылка испорчена»,
/// «уже использована» и «логин занят», это разные экраны.
fn invite_error(err: StoreError) -> ApiError {
    use StatusCode as S;
    match err {
        StoreError::NoSuchInvite { .. } => {
            ApiError::custom(S::NOT_FOUND, "invite_invalid", "ссылка недействительна")
        }
        StoreError::InviteUsed => ApiError::custom(
            S::GONE,
            "invite_used",
            "по этой ссылке уже зарегистрировались",
        ),
        StoreError::InviteRevoked => {
            ApiError::custom(S::GONE, "invite_revoked", "ссылка отозвана администратором")
        }
        StoreError::InviteExpired => {
            ApiError::custom(S::GONE, "invite_expired", "срок действия ссылки истёк")
        }
        StoreError::AlreadyExists { user } => ApiError::custom(
            S::CONFLICT,
            "login_taken",
            format!("логин {user} уже занят"),
        ),
        StoreError::WeakPassword { msg } => {
            ApiError::custom(S::BAD_REQUEST, "weak_password", format!("пароль: {msg}"))
        }
        // Приглашение с ролью admin, выпущенное про запас: пока оно ждало,
        // администратор уже появился другим путём. Их по-прежнему ровно один.
        StoreError::AdminAlreadyExists => ApiError::custom(
            S::CONFLICT,
            "admin_exists",
            "администратор уже назначен, приглашение больше не годится",
        ),
        StoreError::Locked { .. } => ApiError::custom(
            S::SERVICE_UNAVAILABLE,
            "store_busy",
            "хранилище занято, попробуйте ещё раз",
        ),
        other => {
            tracing::error!(%other, "invite operation failed");
            ApiError::Internal
        }
    }
}

/// Дорогие операции с паролем — под семафором, с потолком ожидания и в
/// блокирующем пуле.
///
/// Один argon2 стоит десятки миллисекунд и 19 МБ; без ограничения поток
/// запросов на вход или регистрацию раскладывает сервер по памяти и CPU,
/// причём даже несуществующие логины считают холостой хеш.
///
/// Одного семафора мало: он ограничивает счёт, но не длину очереди к нему.
/// Ждать бесконечно — значит копить работу и заставлять живых пользователей
/// стоять в очереди позади перебора, поэтому после [`HASH_WAIT_MAX`] запрос
/// получает честный 503.
async fn hashing<T, F>(app: &AppState, work: F) -> Result<T, ApiError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let queue = tokio::time::timeout(HASH_WAIT_MAX, Arc::clone(&app.hashing).acquire_owned());
    let permit = match queue.await {
        Ok(Ok(permit)) => permit,
        // Семафор закрыт: такого в работающем сервере не бывает.
        Ok(Err(_)) => return Err(ApiError::Internal),
        Err(_) => {
            tracing::warn!("password hashing queue is saturated, shedding a request");
            return Err(ApiError::custom(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_busy",
                "сервер перегружен, попробуйте ещё раз",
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

/// Запрос к хранилищу — тоже в блокирующем пуле.
///
/// Соединение с SQLite одно и под мьютексом, а при занятой базе (пишет
/// `justcallctl`) ожидание доходит до `BUSY_TIMEOUT`. На рабочем потоке
/// рантайма такое ожидание останавливает не один запрос, а все соединения,
/// которые этому потоку достались.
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

/// Своя учётка: то, что человек про себя настраивает.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeResponse {
    pub user_id: UserId,
    pub role: Role,
    /// Свой номер. `null` — не задан, и тогда справочник пуст: добавить
    /// такого абонента к себе некому.
    pub phone: Option<Phone>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneRequest {
    /// `null` — снять номер.
    pub phone: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactRequest {
    pub phone: String,
}

/// Номер приходит строкой и проверяется здесь, а не в `Deserialize`: отказ
/// разборщика ушёл бы мимо общего формата ошибок — 422 без `code`.
fn phone(raw: &str) -> Result<Phone, ApiError> {
    Phone::new(raw).map_err(|msg| ApiError::BadRequest(format!("invalid phone: {msg}")))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactsResponse {
    pub count: usize,
    /// Номера как их видит хозяин книжки — без всякого намёка на то, есть ли
    /// за номером учётная запись. Иначе книжка стала бы способом проверять,
    /// зарегистрирован ли человек.
    pub contacts: Vec<Phone>,
    /// Изменился ли список этим запросом: номер могли уже добавить раньше.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
}

async fn me(State(app): State<AppState>, headers: HeaderMap) -> Result<Json<MeResponse>, ApiError> {
    let me = authenticate(&app.cfg, &app.users, &headers, None).await?;
    profile(&app, me).await
}

/// Номер вписывается **на доверии**: ни SMS, ни звонка, ни кода. Занятый
/// чужой учёткой номер — единственный отказ по существу.
///
/// Отсюда и лимит: ответ «занят» или «принят» одинаково сообщает, есть ли
/// у номера учётная запись, а значит эта ручка — готовый перебор абонентов
/// сервиса. Считаются **все** попытки, включая удачные (см.
/// [`PHONE_CHANGE_LIMIT`]).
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
    /// Откуда токен. По умолчанию `android`: другого клиента пока нет, и
    /// заставлять его слать очевидное поле незачем.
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

/// §14: куда слать будильник, когда абонент офлайн.
///
/// Токен передаётся **в теле**, а не в пути или query — по той же причине, что
/// и токен приглашения: в access-логах прокси ему делать нечего.
///
/// Ручка — то самое место, где приложение выбирает режим. Зарегистрировал
/// токен — сервер будит пушем; не регистрировал (или снял) — остаётся прежний
/// способ с постоянным WebSocket-соединением.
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
        // Учётку удалили между аутентификацией и записью — та же ситуация,
        // что и в `profile`, и ответ тот же.
        StoreError::NoSuchUser { .. } => AuthError::InvalidToken.into(),
        other => store_error(other),
    })?;

    tracing::info!(user = %me.user, platform = platform.as_str(), "push token registered");
    Ok(StatusCode::NO_CONTENT)
}

/// Снятие токена при выходе из учётной записи: с этого момента телефон
/// перестают будить. Незнакомый токен — тоже успех: ручка идемпотентна, а
/// «такого токена нет» не должно рассказывать, за кем он числится.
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

/// Токен сервер не толкует — он предъявляет его FCM как есть. Проверяется
/// только то, что это вообще похоже на токен: непустая печатная строка
/// разумной длины. Всё остальное отсеет сам Google.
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
        // Учётку удалили между аутентификацией и этим запросом.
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
            "этот номер уже привязан к другой учётной записи",
        ),
        StoreError::TooManyContacts { max } => ApiError::custom(
            S::CONFLICT,
            "too_many_contacts",
            format!("в списке контактов не больше {max} номеров"),
        ),
        other => store_error(other),
    }
}

// ------------------------------------------------------------------- /users

/// Кому можно позвонить. Доступно любому вошедшему.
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
    /// Номер абонента — тот самый, который лежит у меня в контактах. Он же
    /// связывает строку справочника с записью в записной книжке.
    pub phone: Phone,
    /// Подключён прямо сейчас. Офлайн-абоненту `invite` вернёт `user_offline`.
    pub online: bool,
}

/// Справочник абонентов: только взаимные контакты — я добавил его номер,
/// он добавил мой. Заблокированных нет, себя тоже.
///
/// Занятости здесь нет и не будет. Иначе по двум одновременно занятым
/// строкам видно, что эти двое разговаривают друг с другом, — а это ровно то,
/// чего не должно быть видно. Занят абонент или нет, звонящий узнаёт только
/// попыткой звонка: `error{busy}` в ответ на `invite`.
///
/// Это **снимок**, а не подписка: сервер не рассылает изменения присутствия.
/// Клиент обновляет список сам — при открытии экрана контактов и после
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
    /// `None` — пользователь подключён, но в хранилище его уже нет
    /// (удалён после выдачи токена). Аномалия, которую видно.
    pub role: Option<Role>,
    pub created_at: Option<u64>,
    pub disabled: bool,
    /// Свой номер абонента. Виден только администратору — рядовому
    /// пользователю чужие номера показывает лишь его собственный справочник.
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
    /// Unix-время `invite`, секунды.
    pub started_at: u64,
    /// С момента `invite`: дозвон плюс разговор.
    pub age_ms: u64,
    /// Только разговор; `null`, если медиа ещё не установлено.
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

// ------------------------------------------------------------ лимит на вход

/// Сколько ключей держим под наблюдением одновременно.
const MAX_TRACKED_LOGINS: usize = 4096;

/// Скользящее окно попыток на ключ: логин при входе, идентификатор
/// приглашения при регистрации (§13), пользователь при смене номера.
#[derive(Debug, Default)]
pub struct AttemptLimiter {
    attempts: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl AttemptLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Попытка входа или регистрации: лимит и окно из §13.
    fn allow(&self, key: &str) -> bool {
        self.allow_with(key, LOGIN_RATE_LIMIT, LOGIN_RATE_WINDOW)
    }

    /// То же скользящее окно с собственными лимитом и окном: у смены номера
    /// они другие — пять в час против десяти в минуту.
    fn allow_with(&self, key: &str, limit: usize, window_span: Duration) -> bool {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().expect("login limiter mutex");

        // Перебор несуществующих логинов не должен раздувать карту.
        if attempts.len() >= MAX_TRACKED_LOGINS {
            attempts.retain(|_, window| {
                window
                    .back()
                    .is_some_and(|last| now.duration_since(*last) < window_span)
            });
        }
        if attempts.len() >= MAX_TRACKED_LOGINS {
            // Протухшего не осталось — значит, идёт поток по разным логинам.
            // Вытесняем самые давние: у логина, который реально подбирают,
            // попытки свежие, и его счётчик переживёт вытеснение.
            let mut by_age: Vec<(String, Instant)> = attempts
                .iter()
                .filter_map(|(key, window)| window.back().map(|last| (key.clone(), *last)))
                .collect();
            by_age.sort_by_key(|(_, last)| *last);
            // Чистим до половины ёмкости, чтобы не делать это на каждый вход.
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

    /// Удачный вход обнуляет счётчик: лимит бьёт по подбору, а не по человеку,
    /// который вспомнил пароль с пятой попытки.
    fn reset(&self, key: &str) {
        self.attempts
            .lock()
            .expect("login limiter mutex")
            .remove(key);
    }
}

#[cfg(test)]
mod tests;
