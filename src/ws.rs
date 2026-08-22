//! §5.2, §12.2: the life cycle of a WebSocket connection.
//!
//! Transport only: parse a frame, hand it to the registry, write to the socket.
//! No state transitions — those live in `registry.rs`.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::AppState;
use crate::auth::{UserId, authenticate};
use crate::errors::AuthError;
use crate::proto::{ClientMsg, ConnId, ErrorCode, ServerMsg};

/// §4: the browser WebSocket API cannot set headers, so for debugging the
/// token is accepted in the query as well — but only under `DEBUG_UI`.
///
/// In production this is off: the whole query string settles in the access logs
/// of the reverse proxy and in browser history, and a token there is a session.
/// A production client does not need the query, it sets `Authorization: Bearer`.
#[derive(Debug, Deserialize)]
pub struct WsQuery {
    token: Option<String>,
}

/// The close code the write task will put into the Close frame.
type PendingClose = Arc<Mutex<Option<(u16, &'static str)>>>;

pub async fn ws_handler(
    State(app): State<AppState>,
    Query(query): Query<WsQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, AuthError> {
    let query_token = match app.cfg.debug_ui {
        true => query.token.as_deref(),
        false => None,
    };
    let user = authenticate(&app.cfg, &app.users, &headers, query_token)
        .await?
        .user;

    // The library limit is a coarse fuse; the exact §13 limit with code 1009 we
    // apply ourselves, once we see the frame.
    let hard_limit = app.cfg.max_msg_bytes.saturating_add(4096);
    Ok(ws
        .max_message_size(hard_limit)
        .max_frame_size(hard_limit)
        .on_upgrade(move |socket| connection(socket, app, user)))
}

async fn connection(socket: WebSocket, app: AppState, user: UserId) {
    let conn_id = ConnId::new_v4();
    let (sink, stream) = socket.split();
    let (tx, rx) = unbounded_channel::<ServerMsg>();

    let last_seen = Arc::new(Mutex::new(Instant::now()));
    let pending_close: PendingClose = Arc::new(Mutex::new(None));

    tracing::info!(%user, %conn_id, "connection opened");

    // Registration sends `ready` — the first message after the upgrade.
    app.registry.connect(&user, conn_id, tx.clone()).await;

    let writer = tokio::spawn(write_task(
        sink,
        rx,
        app.clone(),
        Arc::clone(&last_seen),
        Arc::clone(&pending_close),
    ));

    // `tx` moves into the read task by value and is dropped along with it —
    // otherwise the channel never closes and the write task never finishes.
    read_task(
        stream,
        app.clone(),
        user.clone(),
        conn_id,
        tx,
        last_seen,
        pending_close,
    )
    .await;

    // Releases the last sender (the one held by the registry) → the write task
    // drains the queue and closes the socket.
    app.registry.disconnect(&user, conn_id).await;
    let _ = writer.await;

    tracing::info!(%user, %conn_id, "connection closed");
}

async fn read_task(
    mut stream: SplitStream<WebSocket>,
    app: AppState,
    user: UserId,
    conn_id: ConnId,
    tx: UnboundedSender<ServerMsg>,
    last_seen: Arc<Mutex<Instant>>,
    pending_close: PendingClose,
) {
    while let Some(frame) = stream.next().await {
        touch(&last_seen);

        let frame = match frame {
            Ok(frame) => frame,
            Err(err) => {
                tracing::debug!(%user, %conn_id, %err, "socket read failed");
                break;
            }
        };

        match frame {
            Message::Text(text) => {
                if text.len() > app.cfg.max_msg_bytes {
                    tracing::warn!(%user, %conn_id, bytes = text.len(), "message too large");
                    set_close(&pending_close, 1009, "message too big");
                    break;
                }
                // The payload is not logged: SDP carries IP addresses (§13).
                match serde_json::from_str::<ClientMsg>(text.as_str()) {
                    Ok(msg) => {
                        tracing::debug!(%user, %conn_id, kind = msg.kind(),
                            call_id = %msg.call_id(), "client message");
                        app.registry.handle(&user, conn_id, msg).await;
                    }
                    Err(err) => {
                        // §5.2: the connection stays alive.
                        tracing::debug!(%user, %conn_id, %err, "malformed message");
                        let _ = tx.send(ServerMsg::error(
                            None,
                            ErrorCode::BadRequest,
                            "malformed message",
                        ));
                    }
                }
            }
            Message::Binary(data) => {
                if data.len() > app.cfg.max_msg_bytes {
                    set_close(&pending_close, 1009, "message too big");
                    break;
                }
                tracing::debug!(%user, %conn_id, "binary frame ignored");
            }
            Message::Close(_) => break,
            // Pongs to our pings and pings from the client (answered by the
            // transport itself) are only there to refresh last_seen.
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }
}

async fn write_task(
    mut sink: SplitSink<WebSocket, Message>,
    mut rx: UnboundedReceiver<ServerMsg>,
    app: AppState,
    last_seen: Arc<Mutex<Instant>>,
    pending_close: PendingClose,
) {
    let mut ticker = tokio::time::interval(app.cfg.ws_ping_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // the first tick fires immediately

    loop {
        tokio::select! {
            outgoing = rx.recv() => {
                let Some(msg) = outgoing else { break };
                let json = match serde_json::to_string(&msg) {
                    Ok(json) => json,
                    Err(err) => {
                        tracing::error!(%err, "failed to serialize a server message");
                        continue;
                    }
                };
                if sink.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let idle = last_seen.lock().expect("last_seen mutex").elapsed();
                if idle > app.cfg.ws_pong_timeout {
                    tracing::info!(idle_secs = idle.as_secs(), "pong timeout");
                    set_close(&pending_close, 1001, "pong timeout");
                    break;
                }
                if sink.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
        }
    }

    let frame = pending_close
        .lock()
        .expect("pending_close mutex")
        .map(|(code, reason)| CloseFrame {
            code,
            reason: reason.into(),
        });
    let _ = sink.send(Message::Close(frame)).await;
    let _ = sink.close().await;
}

fn touch(last_seen: &Arc<Mutex<Instant>>) {
    *last_seen.lock().expect("last_seen mutex") = Instant::now();
}

fn set_close(pending: &PendingClose, code: u16, reason: &'static str) {
    *pending.lock().expect("pending_close mutex") = Some((code, reason));
}
