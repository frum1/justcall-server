//! Точка входа сервера: конфигурация, роутер, аккуратное завершение.

use std::path::Path;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::signal;
use tracing_subscriber::EnvFilter;

use justcall::api;
use justcall::config::{Config, MAX_BODY_BYTES, REQUEST_TIMEOUT};
use justcall::push::{FcmPush, NoopPush, PushSender};
use justcall::registry::Registry;
use justcall::store::Store;
use justcall::{AppState, ws};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    // Путь нужен дальше: в него дописываются секреты, если их не задали.
    // Файла может не быть — тогда его создадут в рабочем каталоге. А если
    // файл есть, но в нём кривая строка (например, значение с пробелом без
    // кавычек), dotenvy молча останавливает разбор на ней и отдаёт все
    // переменные до этой строки — а те, что дальше, тихо становятся
    // умолчаниями. Из этого молчания потом час собирают «сервер получает
    // null» — поэтому здесь не молчим.
    let env_file = match dotenvy::dotenv() {
        Ok(path) => path,
        Err(err) if err.not_found() => std::path::PathBuf::from(".env"),
        Err(err) => {
            tracing::error!(%err, "не удалось разобрать .env: часть переменных не загрузится");
            return Err(err.into());
        }
    };

    let cfg = Arc::new(Config::from_env(Some(&env_file))?);
    let users = Arc::new(Store::open(&cfg.users_db)?);
    if users.is_empty()? {
        tracing::warn!(
            path = %cfg.users_db,
            "user store is empty: create an account with `justcallctl user add <login>` \
             or send an invite with `justcallctl invite create`"
        );
    }
    // §14: будильник для офлайн-абонента. Без сервисного аккаунта Firebase
    // остаётся заглушка — и тогда клиенту нужен постоянный WebSocket.
    // Ключ разбирается здесь же: испорченный PEM должен ронять запуск.
    let push: Arc<dyn PushSender> = match &cfg.fcm {
        Some(fcm) => Arc::new(FcmPush::new(fcm, Arc::clone(&users))?),
        None => Arc::new(NoopPush),
    };
    // Справочник — то же хранилище: кто кому виден, решают взаимные контакты.
    let registry = Registry::new(
        Arc::clone(&cfg),
        push,
        Arc::clone(&users) as Arc<dyn justcall::registry::Directory>,
    );

    tracing::info!(
        bind = %cfg.bind_addr,
        turn_urls = ?cfg.turn_urls,
        turn_ttl_secs = cfg.turn_ttl_secs,
        ring_timeout_secs = cfg.ring_timeout.as_secs(),
        connect_timeout_secs = cfg.connect_timeout.as_secs(),
        reconnect_grace_secs = cfg.reconnect_grace.as_secs(),
        jwt_ttl_secs = cfg.jwt_ttl_secs,
        fcm = cfg.fcm.is_some(),
        wake_timeout_secs = cfg.wake_timeout.as_secs(),
        users_db = %cfg.users_db,
        users = users.count()?,
        "starting"
    );

    warn_about_exposure(&cfg, &env_file);

    let state = AppState::new(Arc::clone(&cfg), users, Arc::clone(&registry));

    // Отладочная страница — только по явному разрешению. `/i` не в счёт:
    // ссылка-приглашение боевая, и без неё регистрации не будет.
    let mut http = Router::new()
        .route("/i", get(invite_page))
        .route("/healthz", get(healthz))
        .route("/.well-known/assetlinks.json", get(assetlinks))
        .merge(api::routes());
    if cfg.debug_ui {
        http = http.route("/", get(index));
    }

    let app = Router::new()
        // `/ws` живёт часами и стоит в стороне от таймаута на запрос;
        // ограничения на его кадры — свои (§13, MAX_MSG_BYTES).
        .route("/ws", get(ws::ws_handler))
        .merge(
            http.layer(middleware::from_fn(time_limit))
                .layer(DefaultBodyLimit::max(MAX_BODY_BYTES)),
        )
        .layer(middleware::from_fn(harden))
        .with_state(state);

    let listener = TcpListener::bind(cfg.bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown(Arc::clone(&registry)))
        .await?;

    Ok(())
}

/// §5.1. Без аутентификации — и поэтому без единой цифры.
///
/// Счётчики отсюда убраны намеренно. Ручка открыта всему свету, а по
/// «звонков: 1» видно, что прямо сейчас кто-то разговаривает: то же самое
/// знание, ради сокрытия которого из справочника убрана занятость. Кому
/// положено — смотрит `/admin/users` и `/admin/calls`.
async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// Отладочная страница на две вкладки (Приложение A, п. 6). Роутится только
/// при `DEBUG_UI`.
async fn index() -> Response {
    // Скрипт и стили в самой странице, внешних источников нет вовсе;
    // `connect-src` открыт для WebSocket, без него отладчику не работать.
    page(
        include_str!("../static/index.html"),
        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
         connect-src 'self' ws: wss:; img-src 'self' data:; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    )
}

/// Страница приглашения. Сам токен лежит в якоре (`/i#<токен>`), который
/// браузер серверу не отправляет, — сюда приходит запрос без секрета,
/// а достаёт его уже JavaScript на странице.
async fn invite_page() -> Response {
    page(
        include_str!("../static/invite.html"),
        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
         connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    )
}

/// Страница со своей политикой: у HTML она мягче общей `default-src 'none'`,
/// которую [`harden`] ставит всему остальному.
fn page(body: &'static str, csp: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, csp),
        ],
        body,
    )
        .into_response()
}

/// Android App Links: файл готовит владелец приложения, мы только отдаём его.
/// Пока не настроен — 404, это нормальное состояние до появления клиента.
async fn assetlinks(State(app): State<AppState>) -> Response {
    let Some(path) = app.cfg.assetlinks_file.as_deref() else {
        return (StatusCode::NOT_FOUND, "assetlinks are not configured\n").into_response();
    };
    match tokio::fs::read_to_string(path).await {
        Ok(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(err) => {
            tracing::error!(path, %err, "cannot read the assetlinks file");
            (StatusCode::NOT_FOUND, "assetlinks are not available\n").into_response()
        }
    }
}

/// Потолок времени на запрос: без него зависший обработчик держит соединение
/// сколько угодно, а сервер — работу, за которой никто не придёт.
///
/// Отмена таймера не прерывает начатый argon2 (блокирующую задачу не отменить),
/// но клиент получает ответ, а не тишину; счёт одновременных хешей ограничен
/// отдельно.
async fn time_limit(req: Request, next: Next) -> Response {
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(response) => response,
        Err(_) => (
            StatusCode::REQUEST_TIMEOUT,
            Json(json!({ "code": "timeout", "message": "request took too long" })),
        )
            .into_response(),
    }
}

/// Заголовки, которые дешевле поставить самим, чем надеяться на прокси.
///
/// Ставятся только если ответ не назначил своего: у HTML-страниц политика
/// собственная (см. [`page`]), у всего остального — запрет на всё.
async fn harden(req: Request, next: Next) -> Response {
    const HEADERS: [(HeaderName, &str); 5] = [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
        // В ответах ходят токены; кешировать их не должен никто.
        (header::CACHE_CONTROL, "no-store"),
    ];

    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    for (name, value) in HEADERS {
        if !headers.contains_key(&name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    }
    response
}

/// То, что при боевом запуске стоит увидеть в логе один раз, а не в отчёте
/// об инциденте.
fn warn_about_exposure(cfg: &Config, env_file: &Path) {
    if cfg.debug_ui {
        tracing::warn!(
            "DEBUG_UI=true: отладочная страница на / и приём токена в ?token= включены. \
             В бою выключите: query-строка с токеном оседает в логах прокси"
        );
    }
    if !cfg.bind_addr.ip().is_loopback() {
        tracing::warn!(
            bind = %cfg.bind_addr,
            "сервер слушает не только на loopback, а TLS он не умеет. Если этот адрес \
             доступен снаружи в обход обратного прокси, пароли и токены идут открытым \
             текстом: слушайте 127.0.0.1 и терминируйте TLS на прокси"
        );
    }
    for path in [env_file, Path::new(&cfg.users_db)] {
        warn_if_readable_by_others(path);
    }
}

/// Секреты и хеши паролей — дело владельца процесса и больше ничьё.
#[cfg(unix)]
fn warn_if_readable_by_others(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let Ok(meta) = std::fs::metadata(path) else {
        return; // файла может не быть — это не наша забота здесь
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        tracing::warn!(
            path = %path.display(), mode = format!("{mode:o}"),
            "файл с секретами читают не только владелец: chmod 600"
        );
    }
}

#[cfg(not(unix))]
fn warn_if_readable_by_others(_path: &Path) {}

async fn shutdown(registry: Arc<Registry>) {
    let ctrl_c = async {
        signal::ctrl_c().await.expect("failed to listen for ctrl-c");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }

    // §2: при рестарте сервера все звонки считаются завершёнными — сообщаем
    // об этом клиентам, пока сокеты живы.
    tracing::info!("shutdown signal received, closing connections");
    registry.shutdown().await;
}
