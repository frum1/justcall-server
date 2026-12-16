//! The server entry point: configuration, router, graceful shutdown.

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
use justcall::config::{self, Config, MAX_BODY_BYTES, REQUEST_TIMEOUT};
use justcall::push::{FcmPush, NoopPush, PushSender};
use justcall::registry::Registry;
use justcall::store::Store;
use justcall::{AppState, ws};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    // The path is needed later: missing secrets are appended to it. The file
    // may not exist — then it is created in the working directory. And if the
    // file does exist but holds a broken line (a value with a space and no
    // quotes, say), dotenvy silently stops parsing there and returns every
    // variable before that line — while the ones after it quietly fall back to
    // defaults. That silence later costs an hour of "the server gets null" —
    // so we do not stay silent here.
    let env_file = match dotenvy::dotenv() {
        Ok(path) => path,
        Err(err) if err.not_found() => std::path::PathBuf::from(".env"),
        Err(err) => {
            tracing::error!(%err, "cannot parse .env: some variables will not be loaded");
            return Err(err.into());
        }
    };

    // The store opens first: with no JWT_SECRET in the environment the signing
    // key is read from the database, and the config cannot be built without it.
    let users = Arc::new(Store::open(config::users_db_from_env())?);
    let cfg = Arc::new(Config::from_env(Some(&env_file), &users)?);
    if users.is_empty()? {
        tracing::warn!(
            path = %cfg.users_db,
            "user store is empty: create an account with `justcallctl user add <login>` \
             or send an invite with `justcallctl invite create`"
        );
    }
    // §14: the wake-up call for an offline subscriber. Without a Firebase
    // service account a stub remains — and then the client needs a permanent
    // WebSocket. The key is parsed right here: a broken PEM must fail the start.
    let push: Arc<dyn PushSender> = match &cfg.fcm {
        Some(fcm) => Arc::new(FcmPush::new(fcm, Arc::clone(&users))?),
        None => Arc::new(NoopPush),
    };
    // The directory is the same store: mutual contacts decide who sees whom.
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

    // The debug page only on an explicit opt-in. `/i` does not count: the
    // invite link is production, and without it nobody registers.
    let mut http = Router::new()
        .route("/i", get(invite_page))
        .route("/healthz", get(healthz))
        .route("/.well-known/assetlinks.json", get(assetlinks))
        .merge(api::routes());
    if cfg.debug_ui {
        http = http.route("/", get(index));
    }

    let app = Router::new()
        // `/ws` lives for hours and stands apart from the request timeout;
        // its frames have limits of their own (§13, MAX_MSG_BYTES).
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

/// §5.1. No authentication — and therefore not a single number.
///
/// The counters are deliberately gone. The endpoint is open to the world, and
/// "calls: 1" reveals that somebody is talking right now — the very knowledge
/// that busy state was removed from the directory to hide. Those who are
/// entitled look at `/admin/users` and `/admin/calls`.
async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// The two-tab debug page (Appendix A, item 6). Routed only under `DEBUG_UI`.
async fn index() -> Response {
    // Script and styles live in the page itself, there are no external sources
    // at all; `connect-src` is open for the WebSocket, the debugger needs it.
    page(
        include_str!("../static/index.html"),
        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
         connect-src 'self' ws: wss:; img-src 'self' data:; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    )
}

/// The invite page. The token itself sits in the fragment (`/i#<token>`), which
/// the browser never sends to the server — the request arrives without the
/// secret, and the JavaScript on the page is what picks it up.
async fn invite_page() -> Response {
    page(
        include_str!("../static/invite.html"),
        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
         connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    )
}

/// A page with a policy of its own: for HTML it is softer than the blanket
/// `default-src 'none'` [`harden`] puts on everything else.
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

/// Android App Links: the app owner prepares the file, we only serve it.
/// Until it is configured — 404, a normal state before the client exists.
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

/// The time ceiling for a request: without it a stuck handler holds the
/// connection indefinitely, and the server holds work nobody will come for.
///
/// Firing the timer does not abort an argon2 already running (a blocking task
/// cannot be cancelled), but the client gets an answer instead of silence; the
/// number of concurrent hashes is capped separately.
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

/// Headers that are cheaper to set ourselves than to hope a proxy sets them.
///
/// Applied only when the response did not set its own: HTML pages have a policy
/// of their own (see [`page`]), everything else gets a blanket denial.
async fn harden(req: Request, next: Next) -> Response {
    const HEADERS: [(HeaderName, &str); 5] = [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
        // Responses carry tokens; nobody should be caching them.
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

/// The things worth seeing once in the log of a production start, rather than
/// in an incident report.
fn warn_about_exposure(cfg: &Config, env_file: &Path) {
    if cfg.debug_ui {
        tracing::warn!(
            "DEBUG_UI=true: the debug page at / and accepting the token in ?token= \
             are on. Turn them off in production: a query string with a token \
             settles in the proxy logs"
        );
    }
    if !cfg.bind_addr.ip().is_loopback() {
        tracing::warn!(
            bind = %cfg.bind_addr,
            "the server listens beyond loopback and speaks no TLS. If this address \
             is reachable from outside, bypassing the reverse proxy, passwords and \
             tokens travel in the clear: listen on 127.0.0.1 and terminate TLS on \
             the proxy"
        );
    }
    let mut secret_files = vec![env_file, Path::new(&cfg.users_db)];
    if let Some(fcm) = &cfg.fcm {
        secret_files.push(Path::new(&fcm.source_path));
    }
    for path in secret_files {
        warn_if_readable_by_others(path);
    }
}

/// Secrets and password hashes are the process owner's business and nobody else's.
#[cfg(unix)]
fn warn_if_readable_by_others(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let Ok(meta) = std::fs::metadata(path) else {
        return; // the file may not exist — not our concern here
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        tracing::warn!(
            path = %path.display(), mode = format!("{mode:o}"),
            "a file with secrets is readable beyond its owner: chmod 600"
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

    // §2: on a server restart every call counts as ended — we tell the clients
    // while the sockets are still alive.
    tracing::info!("shutdown signal received, closing connections");
    registry.shutdown().await;
}
