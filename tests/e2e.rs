//! Acceptance scenarios (§16) over a real server process and real WebSocket
//! connections. There is no media here — only the signalling is checked.

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use justcall::auth::UserId;
use justcall::store::{Phone, Role, Store};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

const RECV_TIMEOUT: Duration = Duration::from_secs(5);
/// The pause that makes "nothing arrived" a trustworthy statement.
const QUIET: Duration = Duration::from_millis(250);
/// The shared password of the test accounts.
const PASSWORD: &str = "test-password-1234";

// ------------------------------------------------------------------- server

struct Server {
    child: Child,
    port: u16,
    users_db: PathBuf,
    /// Everything needed to start the very same server again — see
    /// [`Server::restart`].
    cwd: PathBuf,
    secrets: bool,
    extra: Vec<(String, String)>,
    /// argon2 is slow, so a token per login is fetched exactly once.
    tokens: Mutex<HashMap<String, String>>,
}

impl Server {
    /// The timeouts are shortened so that waiting scenarios finish in seconds.
    async fn start() -> Server {
        let port = free_port();
        let users_db = seed_users(port);
        Server::start_with(
            port,
            users_db,
            Path::new(env!("CARGO_MANIFEST_DIR")),
            true,
            &[],
        )
        .await
    }

    /// `secrets = false` starts the server without `JWT_SECRET`/`TURN_SECRET`,
    /// so it has to generate them itself; `cwd` then has to be temporary, or the
    /// test would append secrets to the developer's working `.env`.
    ///
    /// `extra` overrides the environment — that is how flags like `DEBUG_UI` are tested.
    async fn start_with(
        port: u16,
        users_db: PathBuf,
        cwd: &Path,
        secrets: bool,
        extra: &[(&str, &str)],
    ) -> Server {
        let child = spawn_server(port, &users_db, cwd, secrets, extra);
        let server = Server {
            child,
            port,
            users_db,
            cwd: cwd.to_path_buf(),
            secrets,
            extra: extra
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            tokens: Mutex::new(HashMap::new()),
        };
        server.await_ready().await;
        server
    }

    /// Stops the process and starts it again on the same port, the same database
    /// and the same working directory — the plain restart an operator does. The
    /// tokens already fetched are deliberately kept: whether they still work is
    /// the whole question.
    async fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let extra: Vec<(&str, &str)> = self
            .extra
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.child = spawn_server(self.port, &self.users_db, &self.cwd, self.secrets, &extra);
        self.await_ready().await;
    }

    async fn await_ready(&self) {
        for _ in 0..100 {
            if let Some(body) = self.try_health().await
                && body.contains("\"status\":\"ok\"")
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("server did not become healthy");
    }

    async fn try_health(&self) -> Option<String> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).await.ok()?;
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut buf = String::new();
        stream.read_to_string(&mut buf).await.ok()?;
        Some(buf)
    }

    async fn health(&self) -> Value {
        let raw = self.try_health().await.expect("healthz responds");
        let body = raw.rsplit("\r\n\r\n").next().expect("body");
        serde_json::from_str(body).unwrap_or_else(|_| panic!("healthz json, got {raw:?}"))
    }

    // --- HTTP

    /// A tiny client of our own: pulling in a real one for four requests is overkill.
    async fn request(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let raw = self.raw_request(method, path, token, body).await;
        let status: u16 = raw
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("no status line in {raw:?}"));
        let body = raw.rsplit("\r\n\r\n").next().unwrap_or("");
        let json = serde_json::from_str(body).unwrap_or(Value::Null);
        (status, json)
    }

    /// The whole response, headers included.
    async fn raw_request(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))
            .await
            .expect("connect");

        let body = body.map(|b| b.to_string());
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if let Some(token) = token {
            req.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(body) = &body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        if let Some(body) = &body {
            req.push_str(body);
        }

        stream.write_all(req.as_bytes()).await.expect("write");
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.expect("read");
        raw
    }

    async fn login(&self, login: &str, password: &str) -> (u16, Value) {
        self.request(
            "POST",
            "/auth/login",
            None,
            Some(json!({ "login": login, "password": password })),
        )
        .await
    }

    /// The JWT of a test user; cached, argon2 is never fast.
    async fn token(&self, login: &str) -> String {
        if let Some(token) = self.tokens.lock().await.get(login) {
            return token.clone();
        }
        let (status, body) = self.login(login, PASSWORD).await;
        assert_eq!(status, 200, "could not sign in as {login}: {body}");
        let token = body["token"].as_str().expect("token").to_owned();
        self.tokens
            .lock()
            .await
            .insert(login.to_owned(), token.clone());
        token
    }

    async fn get_as(&self, path: &str, login: &str) -> (u16, Value) {
        let token = self.token(login).await;
        self.request("GET", path, Some(&token), None).await
    }

    /// How many calls are alive right now.
    ///
    /// Through `/admin/calls`, not `/healthz`: the open endpoint has no counters
    /// any more — "calls: 1" would reveal that somebody is talking.
    async fn live_calls(&self) -> u64 {
        let (status, body) = self.get_as("/admin/calls", "root").await;
        assert_eq!(status, 200, "{body}");
        body["count"].as_u64().expect("count")
    }

    /// How many users are connected.
    async fn online_users(&self) -> u64 {
        let (status, body) = self.get_as("/admin/users", "root").await;
        assert_eq!(status, 200, "{body}");
        body["online"].as_u64().expect("online")
    }

    // --- WebSocket

    async fn connect(&self, login: &str) -> Client {
        let token = self.token(login).await;
        self.connect_with_token(&token).await
    }

    /// The production path: the token in a header. `?token=` exists only under
    /// `DEBUG_UI` and is tested separately — see `query_token_needs_debug_ui`.
    async fn connect_with_token(&self, token: &str) -> Client {
        self.connect_with_header(token)
            .await
            .expect("websocket upgrade")
    }

    async fn connect_with_header(&self, token: &str) -> Result<Client, String> {
        let mut req = format!("ws://127.0.0.1:{}/ws", self.port)
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("Authorization", format!("Bearer {token}").parse().unwrap());
        match connect_async(req).await {
            Ok((ws, _)) => Ok(Client { ws }),
            Err(err) => Err(err.to_string()),
        }
    }

    /// Connecting with the token in the query string — what the debug page does.
    async fn connect_with_query(&self, token: &str) -> Result<Client, String> {
        let url = format!("ws://127.0.0.1:{}/ws?token={token}", self.port);
        match connect_async(url).await {
            Ok((ws, _)) => Ok(Client { ws }),
            Err(err) => Err(err.to_string()),
        }
    }
}

/// Starts the server binary. Split out of [`Server::start_with`] so that
/// [`Server::restart`] can bring up the very same process again.
fn spawn_server(
    port: u16,
    users_db: &Path,
    cwd: &Path,
    secrets: bool,
    extra: &[(&str, &str)],
) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_justcall"));
    command
        .env("BIND_ADDR", format!("127.0.0.1:{port}"))
        .env(
            "TURN_URLS",
            "turns:turn.example.com:443?transport=tcp,turn:turn.example.com:3478",
        )
        .env("TURN_TTL_SECS", "21600")
        .env("RING_TIMEOUT_SECS", "2")
        .env("CONNECT_TIMEOUT_SECS", "2")
        .env("RECONNECT_GRACE_SECS", "2")
        .env("WS_PING_INTERVAL_SECS", "1")
        .env("WS_PONG_TIMEOUT_SECS", "30")
        .env("USERS_DB", users_db)
        .env("JWT_TTL_SECS", "3600")
        .env("MAX_MSG_BYTES", "65536")
        .env("DOMAIN", format!("http://127.0.0.1:{port}"))
        .env("RUST_LOG", "warn")
        // Environment variables win over .env: dotenvy does not overwrite what
        // is already set, so the developer's settings do not disturb the tests.
        .current_dir(cwd)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());

    if secrets {
        command
            .env("TURN_SECRET", "test-secret")
            .env("JWT_SECRET", "e2e-secret-key-of-sufficient-length");
    } else {
        // Inheriting from `cargo test` would defeat the whole point of the check.
        command.env_remove("TURN_SECRET").env_remove("JWT_SECRET");
    }
    for (key, value) in extra {
        command.env(key, value);
    }
    command.spawn().expect("server binary starts")
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for suffix in ["", "-wal", "-shm"] {
            let mut name = self.users_db.as_os_str().to_owned();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

// ------------------------------------------------------ first start from scratch

#[tokio::test]
async fn a_missing_database_is_created_on_startup() {
    let port = free_port();
    let users_db = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("absent-{port}.db"));
    let _ = std::fs::remove_file(&users_db);

    let server = Server::start_with(
        port,
        users_db.clone(),
        Path::new(env!("CARGO_MANIFEST_DIR")),
        true,
        &[],
    )
    .await;
    assert_eq!(server.health().await["status"], json!("ok"));
    assert!(users_db.exists(), "the store has to be created on its own");

    // No users — signing in is impossible, but that is a normal refusal, not a crash.
    let (status, body) = server.login("alice", PASSWORD).await;
    assert_eq!(status, 401, "{body}");

    // This is how justcallctl creates a user: the server picks it up without a
    // restart, because it watches the file.
    let store = Store::open(&users_db).expect("the created database can be read");
    assert!(store.is_empty().unwrap());
    store
        .add(UserId::new("alice").unwrap(), PASSWORD, Role::User)
        .unwrap();

    let mut alice = server.connect("alice").await;
    assert_eq!(alice.expect("ready").await["userId"], json!("alice"));
}

// ---------------------------------------------------- first start with no secrets

#[tokio::test]
async fn missing_secrets_are_generated_and_survive_a_restart() {
    let port = free_port();
    let users_db = seed_users(port);
    // The directory has to be OUTSIDE the project tree: dotenvy looks for .env up
    // the tree, and from target/tmp it would find the repository's own .env — the
    // test would silently append secrets to the developer's working file.
    let dir = std::env::temp_dir().join(format!("justcall-firstrun-{port}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("working directory");
    let env_file = dir.join(".env");

    // Neither JWT_SECRET nor TURN_SECRET — the server has to come up on its own.
    let mut server = Server::start_with(port, users_db.clone(), &dir, false, &[]).await;
    let token = server.token("alice").await;

    // TURN_SECRET goes to .env, because coturn reads it from there.
    let written = std::fs::read_to_string(&env_file).expect(".env was created");
    let turn = written
        .lines()
        .find_map(|l| l.strip_prefix("TURN_SECRET="))
        .expect("TURN_SECRET was written");
    assert!(turn.len() >= 32, "the relay secret is too short");
    // The signing key does not: an env file the server writes for itself is not
    // durable — under docker it lives inside the container. It goes to the
    // database instead, and the check below is what that buys.
    assert!(
        !written.contains("JWT_SECRET="),
        "the signing key must not be written to .env: {written}"
    );

    // The coturn credentials are computed from the freshly generated secret.
    let mut alice = server.connect_with_token(&token).await;
    let ready = alice.expect("ready").await;
    assert!(!ready["turn"]["credential"].as_str().unwrap().is_empty());
    drop(alice);

    // A plain restart on the same database: the token issued before it still works.
    server.restart().await;
    let mut alice = server.connect_with_token(&token).await;
    assert_eq!(alice.expect("ready").await["userId"], json!("alice"));
    drop(alice);

    // And the case that used to sign everybody out: `docker compose up -d` after
    // an image update recreates the container, so the working directory — .env
    // and all — is gone, while the database sits on a volume and stays. The
    // signing key has to come back from the database, not be invented anew.
    std::fs::remove_file(&env_file).expect("remove .env");
    server.restart().await;
    let mut alice = server.connect_with_token(&token).await;
    assert_eq!(
        alice.expect("ready").await["userId"],
        json!("alice"),
        "a token issued before the restart must still be valid"
    );

    let (status, _) = server.request("GET", "/me", Some(&token), None).await;
    assert_eq!(status, 200, "and the HTTP API accepts it too");

    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------ a broken .env is not swallowed

/// A value with a space and no quotes stops dotenvy's `.env` parsing on that
/// line — every variable further down the file quietly stays at its default. The
/// main function used to swallow that error and bring the server up as if nothing
/// had happened; now it refuses instead of serving `null` where the server name
/// belongs.
#[tokio::test]
async fn a_malformed_env_file_refuses_to_start() {
    let dir = std::env::temp_dir().join(format!("justcall-badenv-{}", free_port()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("working directory");
    std::fs::write(
        dir.join(".env"),
        "DISPLAY_NAME=Test server\nADMIN_DISPLAY_NAME=frum\n",
    )
    .expect(".env was written");

    let output = Command::new(env!("CARGO_BIN_EXE_justcall"))
        .current_dir(&dir)
        .env_remove("TURN_SECRET")
        .env_remove("JWT_SECRET")
        .output()
        .expect("the process starts and exits");

    assert!(
        !output.status.success(),
        "a server with a broken .env has to refuse, not come up on defaults"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LineParse") || stderr.contains(".env"),
        "the message has to point at .env: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .unwrap()
        .port()
}

/// A store per server instance: the tests run in parallel and modify it.
fn seed_users(port: u16) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("users-{port}.db"));
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(name));
    }

    let store = Store::open(&path).expect("new store");
    for login in ["alice", "bob", "carol"] {
        store
            .add(UserId::new(login).unwrap(), PASSWORD, Role::User)
            .expect("add user");
    }
    store
        .add(UserId::new("root").unwrap(), PASSWORD, Role::Admin)
        .expect("add admin");

    // Everybody knows everybody: visibility is mutual, and without address books
    // the call scenarios would never start.
    for login in SEEDED {
        store
            .set_phone(&UserId::new(*login).unwrap(), Some(&seeded_phone(login)))
            .expect("set phone");
    }
    for login in SEEDED {
        for peer in SEEDED.iter().filter(|p| p != &login) {
            store
                .add_contact(&UserId::new(*login).unwrap(), &seeded_phone(peer))
                .expect("add contact");
        }
    }
    path
}

/// The accounts created in every database. The order only matters for the numbers.
const SEEDED: &[&str] = &["alice", "bob", "carol", "root"];

/// The number of a test account: `7900000001` for the first, and so on down the list.
fn seeded_phone(login: &str) -> Phone {
    let n = SEEDED
        .iter()
        .position(|p| *p == login)
        .expect("an account from the list");
    Phone::new(&format!("790000000{}", n + 1)).expect("valid phone")
}

// ------------------------------------------------------------------- client

struct Client {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl Client {
    async fn send(&mut self, msg: Value) {
        self.ws
            .send(Message::Text(msg.to_string().into()))
            .await
            .expect("send");
    }

    async fn send_raw(&mut self, text: &str) {
        self.ws
            .send(Message::Text(text.into()))
            .await
            .expect("send");
    }

    /// The next application message (ping/pong are transparent).
    async fn recv(&mut self) -> Value {
        match tokio::time::timeout(RECV_TIMEOUT, self.next_text()).await {
            Ok(Some(v)) => v,
            Ok(None) => panic!("socket closed while waiting for a message"),
            Err(_) => panic!("timed out waiting for a message"),
        }
    }

    async fn expect(&mut self, ty: &str) -> Value {
        let msg = self.recv().await;
        assert_eq!(msg["type"], json!(ty), "unexpected message: {msg}");
        msg
    }

    /// Makes sure nothing arrived within [`QUIET`].
    async fn expect_silence(&mut self) {
        if let Ok(msg) = tokio::time::timeout(QUIET, self.next_text()).await {
            panic!("expected silence, got {msg:?}");
        }
    }

    async fn next_text(&mut self) -> Option<Value> {
        while let Some(frame) = self.ws.next().await {
            match frame {
                Ok(Message::Text(text)) => {
                    return Some(serde_json::from_str(&text).expect("server sends json"));
                }
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => continue,
            }
        }
        None
    }

    /// Waits for the server to close the socket; returns the code from the Close frame.
    async fn expect_closed(&mut self) -> Option<u16> {
        let closed = tokio::time::timeout(RECV_TIMEOUT, async {
            while let Some(frame) = self.ws.next().await {
                match frame {
                    Ok(Message::Close(frame)) => return frame.map(|f| u16::from(f.code)),
                    Err(_) => return None,
                    Ok(_) => continue,
                }
            }
            None
        })
        .await;
        closed.expect("socket should have been closed by the server")
    }
}

fn call_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Alice and Bob are connected, `ready` has already been read.
async fn pair(server: &Server) -> (Client, Client) {
    let mut alice = server.connect("alice").await;
    let mut bob = server.connect("bob").await;
    alice.expect("ready").await;
    bob.expect("ready").await;
    (alice, bob)
}

async fn invite(alice: &mut Client, bob: &mut Client, to: &str) -> String {
    let id = call_id();
    alice
        .send(json!({"type":"invite","callId":id,"to":to,"sdp":"v=0 offer"}))
        .await;
    let incoming = bob.expect("incoming").await;
    assert_eq!(incoming["callId"], json!(id));
    assert_eq!(incoming["from"], json!("alice"));
    assert_eq!(incoming["sdp"], json!("v=0 offer"));
    id
}

// ---------------------------------------------------------------- scenarios

#[tokio::test]
async fn ready_carries_turn_credentials() {
    let server = Server::start().await;
    let mut alice = server.connect("alice").await;

    let ready = alice.expect("ready").await;
    assert_eq!(ready["userId"], json!("alice"));
    assert_eq!(ready["activeCall"], Value::Null);
    let turn = &ready["turn"];
    assert_eq!(
        turn["urls"][0],
        json!("turns:turn.example.com:443?transport=tcp")
    );
    assert_eq!(turn["ttlSecs"], json!(21600));
    let username = turn["username"].as_str().unwrap();
    let (expiry, user) = username.split_once(':').expect("expiry:user");
    assert_eq!(user, "alice");
    assert!(expiry.parse::<u64>().unwrap() > 0);
    assert!(!turn["credential"].as_str().unwrap().is_empty());

    // The secret does not leak outside in any form.
    assert!(!ready.to_string().contains("test-secret"));
}

/// `TURN_URLS` may be left unset entirely: by default the relay is looked for on
/// the same host as the server — exactly where docker-compose puts it. An empty
/// value of the variable is the same as an unset one (§3).
#[tokio::test]
async fn turn_urls_default_to_the_server_host() {
    let port = free_port();
    let server = Server::start_with(
        port,
        seed_users(port),
        Path::new(env!("CARGO_MANIFEST_DIR")),
        true,
        &[("TURN_URLS", "")],
    )
    .await;
    let mut alice = server.connect("alice").await;

    let ready = alice.expect("ready").await;
    assert_eq!(
        ready["turn"]["urls"],
        json!(["turn:127.0.0.1:3478", "turn:127.0.0.1:3478?transport=tcp"])
    );
}

#[tokio::test]
async fn auth_via_header_and_rejection_of_bad_tokens() {
    let server = Server::start().await;

    let token = server.token("alice").await;
    let mut alice = server.connect_with_header(&token).await.unwrap();
    assert_eq!(alice.expect("ready").await["userId"], json!("alice"));

    let Err(err) = server.connect_with_header("nope").await else {
        panic!("unknown token must not be upgraded");
    };
    assert!(err.contains("401"), "expected HTTP 401, got {err}");

    // A token signed with another key is no better than garbage.
    let forged = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJhZG1pbiIsImlhdCI6MSwiZXhwIjo0MTAyNDQ0ODAwfQ.\
                  0000000000000000000000000000000000000000000";
    let Err(err) = server.connect_with_header(forged).await else {
        panic!("forged token must not be upgraded");
    };
    assert!(err.contains("401"), "expected HTTP 401, got {err}");
}

#[tokio::test]
async fn login_issues_a_working_token() {
    let server = Server::start().await;

    let (status, body) = server.login("alice", PASSWORD).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["userId"], json!("alice"));
    assert_eq!(body["role"], json!("user"));
    assert_eq!(body["expiresIn"], json!(3600));
    // The password is not returned in any form.
    assert!(!body.to_string().contains(PASSWORD));

    let mut alice = server
        .connect_with_token(body["token"].as_str().unwrap())
        .await;
    assert_eq!(alice.expect("ready").await["userId"], json!("alice"));
}

#[tokio::test]
async fn login_refuses_wrong_credentials_without_leaking_anything() {
    let server = Server::start().await;

    let (status, body) = server.login("alice", "wrong-password").await;
    assert_eq!(status, 401);
    assert_eq!(body["code"], json!("unauthorized"));

    // A non-existent login answers exactly the same — accounts cannot be enumerated.
    let (status, unknown) = server.login("nobody", "wrong-password").await;
    assert_eq!(status, 401);
    assert_eq!(unknown, body);

    // A malformed login is a request error, not a refusal of access.
    let (status, body) = server.login("Alice!", PASSWORD).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], json!("bad_request"));
}

#[tokio::test]
async fn brute_force_is_rate_limited() {
    let server = Server::start().await;

    for attempt in 0..10 {
        let (status, _) = server.login("carol", "wrong-password").await;
        assert_eq!(status, 401, "attempt {attempt}");
    }
    let (status, body) = server.login("carol", "wrong-password").await;
    assert_eq!(status, 429);
    assert_eq!(body["code"], json!("rate_limited"));

    // Even with the right password: the limit is per login until the window passes.
    let (status, _) = server.login("carol", PASSWORD).await;
    assert_eq!(status, 429);
    // The neighbouring account is untouched.
    let (status, _) = server.login("alice", PASSWORD).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn refresh_extends_the_session() {
    let server = Server::start().await;
    let token = server.token("alice").await;

    let (status, body) = server
        .request("POST", "/auth/refresh", Some(&token), None)
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["userId"], json!("alice"));

    let mut alice = server
        .connect_with_token(body["token"].as_str().unwrap())
        .await;
    assert_eq!(alice.expect("ready").await["userId"], json!("alice"));

    let (status, _) = server
        .request("POST", "/auth/refresh", Some("garbage"), None)
        .await;
    assert_eq!(status, 401);
    let (status, _) = server.request("POST", "/auth/refresh", None, None).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn blocking_a_user_revokes_a_live_token() {
    let server = Server::start().await;
    let token = server.token("carol").await;
    server.connect_with_token(&token).await; // the token works

    Store::open(&server.users_db)
        .unwrap()
        .set_disabled(&UserId::new("carol").unwrap(), true)
        .unwrap();

    // The server re-reads the store itself, no restart needed.
    let Err(err) = server.connect_with_header(&token).await else {
        panic!("disabled user must not connect");
    };
    assert!(err.contains("401"), "expected HTTP 401, got {err}");

    let (status, _) = server.login("carol", PASSWORD).await;
    assert_eq!(
        status, 401,
        "a disabled user must not sign in, password or not"
    );
}

// ------------------------------------------------------- registration by invite

/// Issues an invite the way an administrator does and returns the token itself
/// (out of a link of the form `https://host/i#<token>`).
fn issue_invite(server: &Server, role: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
        .args(["invite", "create", "--by", "root", "--role", role])
        .env("USERS_DB", &server.users_db)
        .output()
        .expect("justcallctl runs");
    assert!(
        out.status.success(),
        "invite create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let link = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    link.rsplit('#')
        .next()
        .expect("the token in the fragment")
        .to_owned()
}

#[tokio::test]
async fn an_invite_turns_into_a_working_account() {
    let server = Server::start().await;
    let token = issue_invite(&server, "user");

    let (status, body) = server
        .request(
            "POST",
            "/invites/check",
            None,
            Some(json!({"token": token})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["valid"], json!(true));
    assert_eq!(body["role"], json!("user"));
    assert!(body["expiresAt"].as_u64().unwrap() > 0);

    let (status, body) = server
        .request(
            "POST",
            "/invites/redeem",
            None,
            Some(json!({"token": token, "login": "ivanov", "password": "brand-new-password"})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["userId"], json!("ivanov"));
    assert_eq!(body["role"], json!("user"));

    // Registration hands out a working token at once — no separate sign-in needed.
    let token = body["token"].as_str().unwrap().to_owned();
    let mut ivanov = server.connect_with_token(&token).await;
    assert_eq!(ivanov.expect("ready").await["userId"], json!("ivanov"));

    // And an ordinary password sign-in works too.
    let (status, _) = server.login("ivanov", "brand-new-password").await;
    assert_eq!(status, 200);

    // But they see nobody and nobody sees them: they have no number.
    let (_, body) = server.request("GET", "/users", Some(&token), None).await;
    assert_eq!(body["count"], json!(0), "{body}");
    let (_, body) = server.get_as("/users", "alice").await;
    assert!(!body.to_string().contains("ivanov"), "{body}");

    // The link appears once the numbers are written down on both sides.
    let number = "79005550001";
    let alice = server.token("alice").await;
    for (method, path, token, body) in [
        ("PUT", "/me/phone", &token, json!({ "phone": number })),
        (
            "POST",
            "/me/contacts",
            &token,
            json!({ "phone": seeded_phone("alice").as_str() }),
        ),
        ("POST", "/me/contacts", &alice, json!({ "phone": number })),
    ] {
        let (status, body) = server.request(method, path, Some(token), Some(body)).await;
        assert_eq!(status, 200, "{method} {path}: {body}");
    }

    let (_, body) = server.get_as("/users", "alice").await;
    assert!(
        body["users"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["userId"] == json!("ivanov") && u["phone"] == json!(number)),
        "{body}"
    );
}

#[tokio::test]
async fn an_invite_works_exactly_once() {
    let server = Server::start().await;
    let token = issue_invite(&server, "user");
    let redeem = |login: &str| {
        let body = json!({"token": token, "login": login, "password": "brand-new-password"});
        server.request("POST", "/invites/redeem", None, Some(body))
    };

    let (status, _) = redeem("ivanov").await;
    assert_eq!(status, 200);

    let (status, body) = redeem("petrov").await;
    assert_eq!(status, 410);
    assert_eq!(body["code"], json!("invite_used"));

    let (status, body) = server
        .request(
            "POST",
            "/invites/check",
            None,
            Some(json!({"token": token})),
        )
        .await;
    assert_eq!(status, 410);
    assert_eq!(body["code"], json!("invite_used"));

    // No second account appeared.
    let (_, users) = server.get_as("/admin/users", "root").await;
    assert!(!users.to_string().contains("petrov"));
}

#[tokio::test]
async fn invite_refusals_are_distinguishable() {
    let server = Server::start().await;

    let (status, body) = server
        .request(
            "POST",
            "/invites/check",
            None,
            Some(json!({"token": "never-was-issued"})),
        )
        .await;
    assert_eq!(status, 404);
    assert_eq!(body["code"], json!("invite_invalid"));

    let token = issue_invite(&server, "user");
    let redeem = |login: &str, password: &str| {
        let body = json!({"token": token, "login": login, "password": password});
        server.request("POST", "/invites/redeem", None, Some(body))
    };

    // A taken login and a weak password are different screens in the client.
    let (status, body) = redeem("alice", "brand-new-password").await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], json!("login_taken"));

    let (status, body) = redeem("ivanov", "short").await;
    assert_eq!(status, 400);
    assert_eq!(body["code"], json!("weak_password"));

    let (status, body) = redeem("Ivanov!", "brand-new-password").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], json!("bad_request"));

    // None of the misfires burned the invite.
    let (status, _) = redeem("ivanov", "brand-new-password").await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn a_revoked_invite_is_refused() {
    let server = Server::start().await;
    let token = issue_invite(&server, "user");

    let id = {
        let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
            .args(["invite", "list", "--json"])
            .env("USERS_DB", &server.users_db)
            .output()
            .expect("justcallctl runs");
        let rows: Value = serde_json::from_slice(&out.stdout).expect("json");
        rows[0]["id"].as_str().expect("id").to_owned()
    };
    let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
        .args(["invite", "revoke", &id])
        .env("USERS_DB", &server.users_db)
        .output()
        .expect("justcallctl runs");
    assert!(out.status.success());

    let (status, body) = server
        .request(
            "POST",
            "/invites/redeem",
            None,
            Some(json!({"token": token, "login": "ivanov", "password": "brand-new-password"})),
        )
        .await;
    assert_eq!(status, 410);
    assert_eq!(body["code"], json!("invite_revoked"));
}

#[tokio::test]
async fn an_admin_invite_creates_an_admin() {
    let server = Server::start().await;
    // We free the seat: `root` from seed_users is the only admin, and there are
    // exactly as many of them as there can be — one.
    Store::open(&server.users_db)
        .unwrap()
        .set_role(&UserId::new("root").unwrap(), Role::User)
        .unwrap();
    let token = issue_invite(&server, "admin");

    let (status, body) = server
        .request(
            "POST",
            "/invites/redeem",
            None,
            Some(json!({"token": token, "login": "newadmin", "password": "brand-new-password"})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["role"], json!("admin"));

    // The role is real: the admin endpoints opened up.
    let (status, _) = server
        .request(
            "GET",
            "/admin/calls",
            Some(body["token"].as_str().unwrap()),
            None,
        )
        .await;
    assert_eq!(status, 200);
}

// ------------------------------------------ exactly one admin, and they are in charge

/// A second `--role admin` cannot be issued while the first administrator is in place.
#[tokio::test]
async fn a_second_admin_invite_is_refused_while_one_exists() {
    let server = Server::start().await;
    let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
        .args(["invite", "create", "--by", "root", "--role", "admin"])
        .env("USERS_DB", &server.users_db)
        .output()
        .expect("justcallctl runs");
    assert!(
        !out.status.success(),
        "a second invite --role admin went through"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("only one admin"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A link with the admin role could have been issued while there was no admin; if
/// one appeared by another route meanwhile, redemption refuses instead of
/// creating a second one.
#[tokio::test]
async fn a_stale_admin_invite_is_refused_once_an_admin_exists() {
    let server = Server::start().await;
    let store = Store::open(&server.users_db).unwrap();
    let root = UserId::new("root").unwrap();

    store.set_role(&root, Role::User).unwrap();
    let token = issue_invite(&server, "admin");
    store.set_role(&root, Role::Admin).unwrap();

    let (status, body) = server
        .request(
            "POST",
            "/invites/redeem",
            None,
            Some(json!({"token": token, "login": "newadmin", "password": "brand-new-password"})),
        )
        .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], json!("admin_exists"));

    let (_, users) = server.get_as("/admin/users", "root").await;
    assert!(!users.to_string().contains("newadmin"), "{users}");
}

// ------------------------------------------------- invites from the app itself

/// Anyone signed in invites somebody themselves, no administrator, no `justcallctl`.
#[tokio::test]
async fn a_user_can_self_issue_a_working_invite() {
    let server = Server::start().await;
    let token = server.token("alice").await;

    let (status, body) = server
        .request("POST", "/me/invites", Some(&token), None)
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["role"], json!("user"));
    assert!(body["expiresAt"].as_u64().unwrap() > 0);
    let url = body["url"].as_str().expect("url");
    assert!(url.contains("/i#"), "{url}");
    let invite_token = url.rsplit('#').next().unwrap();

    let (status, body) = server
        .request(
            "POST",
            "/invites/redeem",
            None,
            Some(json!({
                "token": invite_token,
                "login": "dave",
                "password": "brand-new-password",
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    // Even if an admin issued it, the role of a self-issued invite is always
    // `user`: minting administrators this way is impossible.
    assert_eq!(body["role"], json!("user"));

    let dave_token = body["token"].as_str().unwrap().to_owned();
    let mut dave = server.connect_with_token(&dave_token).await;
    assert_eq!(dave.expect("ready").await["userId"], json!("dave"));
}

/// No link without a token — the endpoint is not for anonymous callers.
#[tokio::test]
async fn self_issued_invites_need_a_token() {
    let server = Server::start().await;
    let (status, _) = server.request("POST", "/me/invites", None, None).await;
    assert_eq!(status, 401);
}

/// The same principle as with changing a number: enumeration is bounded by a
/// window, not by the account as a whole.
#[tokio::test]
async fn self_issued_invites_run_out_of_budget() {
    let server = Server::start().await;
    let token = server.token("carol").await;

    let mut refused = 0;
    for _ in 0..justcall::config::INVITE_CREATE_LIMIT + 2 {
        let (status, body) = server
            .request("POST", "/me/invites", Some(&token), None)
            .await;
        if status == 429 {
            assert_eq!(body["code"], json!("rate_limited"));
            refused += 1;
        }
    }
    assert!(refused >= 1, "invite flooding was not stopped");

    // The limit targets one endpoint, not the account as a whole.
    let (status, _) = server.request("GET", "/me", Some(&token), None).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn the_invite_page_keeps_the_token_out_of_the_request() {
    let server = Server::start().await;
    let (status, _) = server.request("GET", "/i", None, None).await;
    assert_eq!(status, 200, "the invite page has to be served");

    // The token lives in the fragment, so the server never sees it in the request —
    // the page reads it from location.hash and sends it in the POST body.
    let (status, _) = server.request("GET", "/i#anything", None, None).await;
    assert_eq!(status, 200);

    // App Links are not configured — a normal state before the client exists.
    let (status, _) = server
        .request("GET", "/.well-known/assetlinks.json", None, None)
        .await;
    assert_eq!(status, 404);
}

// --------------------------------------------------------- /server-info

/// Without a token the endpoint stays silent — this is not the sign-in screen but
/// information for a client that already signed in.
#[tokio::test]
async fn server_info_needs_a_token() {
    let server = Server::start().await;
    let (status, _) = server.request("GET", "/server-info", None, None).await;
    assert_eq!(status, 401);
}

/// By default the server name is derived from `DOMAIN`, and the admin contact is
/// empty when nobody set it.
#[tokio::test]
async fn server_info_reports_defaults() {
    let server = Server::start().await;
    let (status, body) = server.get_as("/server-info", "alice").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["server_name"], json!("127.0.0.1"));
    assert_eq!(body["admin_contact"], Value::Null);
    assert_eq!(body["min_client_version"], json!(1));
}

/// Whatever is set in the environment reaches the client as is.
#[tokio::test]
async fn server_info_reflects_configured_identity() {
    let port = free_port();
    let server = Server::start_with(
        port,
        seed_users(port),
        Path::new(env!("CARGO_MANIFEST_DIR")),
        true,
        &[
            ("SERVER_NAME", "calls.frum.live"),
            ("DISPLAY_NAME", "Home calling"),
            ("ADMIN_DISPLAY_NAME", "Frum"),
            ("ADMIN_CONTACT", "@frum_tg"),
            ("MIN_CLIENT_VERSION", "3"),
        ],
    )
    .await;

    let (status, body) = server.get_as("/server-info", "alice").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!({
            "server_name": "calls.frum.live",
            "display_name": "Home calling",
            "admin_display_name": "Frum",
            "admin_contact": "@frum_tg",
            "min_client_version": 3,
            // FCM is not configured in the tests: a permanent connection is all
            // the client has.
            "fcm_supported": false,
        })
    );
}

// ------------------------------------------------------------ the debug surface

/// By default there is no debug page, and a token in the query is not accepted.
#[tokio::test]
async fn the_debug_surface_is_off_by_default() {
    let server = Server::start().await;

    let (status, _) = server.request("GET", "/", None, None).await;
    assert_eq!(status, 404, "the debug page is not for production");

    // The token is real — the refusal is precisely because it is in the query
    // string, which settles wholesale in the reverse proxy's logs.
    let token = server.token("alice").await;
    let err = match server.connect_with_query(&token).await {
        Err(err) => err,
        Ok(_) => panic!("a query token must not let anyone in"),
    };
    assert!(err.contains("401"), "expected 401, got: {err}");

    // The same token in a header works: the channel is closed, not the account.
    server
        .connect_with_header(&token)
        .await
        .expect("the header keeps working");

    // `/i` is not behind the flag: accounts are created through that link.
    let (status, _) = server.request("GET", "/i", None, None).await;
    assert_eq!(status, 200);
}

/// With the flag both come back — otherwise there is nothing to debug with.
#[tokio::test]
async fn debug_ui_brings_the_page_and_the_query_token_back() {
    let port = free_port();
    let server = Server::start_with(
        port,
        seed_users(port),
        Path::new(env!("CARGO_MANIFEST_DIR")),
        true,
        &[("DEBUG_UI", "true")],
    )
    .await;

    let raw = server.raw_request("GET", "/", None, None).await;
    assert!(raw.starts_with("HTTP/1.1 200"), "{raw:.60}");
    // The page has a policy of its own, softer than the blanket `default-src
    // 'none'`: without `unsafe-inline` its own script would not run.
    assert!(
        raw.to_lowercase()
            .contains("content-security-policy: default-src 'self'"),
        "the page has to carry a policy of its own: {raw:.400}"
    );

    let token = server.token("alice").await;
    server
        .connect_with_query(&token)
        .await
        .expect("under the flag a query token works");
}

/// The headers that must not depend on the proxy's settings.
#[tokio::test]
async fn responses_carry_hardening_headers() {
    let server = Server::start().await;
    let raw = server.raw_request("GET", "/healthz", None, None).await;

    for header in [
        "x-content-type-options: nosniff",
        "referrer-policy: no-referrer",
        "x-frame-options: DENY",
        "cache-control: no-store",
        "content-security-policy: default-src 'none'",
    ] {
        assert!(
            raw.to_lowercase().contains(&header.to_lowercase()),
            "no {header} header: {raw:.400}"
        );
    }
}

// ------------------------------------------------------ the phone number limit

/// The answers "taken" and "accepted" tell equally well whether a number has an
/// account, so enumeration runs into the limit — every attempt counts.
#[tokio::test]
async fn probing_phone_numbers_runs_out_of_budget() {
    let server = Server::start().await;
    let token = server.token("carol").await;

    let mut refused = 0;
    for n in 0..8 {
        let (status, body) = server
            .request(
                "PUT",
                "/me/phone",
                Some(&token),
                Some(json!({ "phone": format!("7900000{n:04}") })),
            )
            .await;
        if status == 429 {
            assert_eq!(body["code"], json!("rate_limited"));
            refused += 1;
        }
    }
    assert!(refused >= 2, "number enumeration was not stopped");

    // The limit targets enumeration, not the account: everything else works.
    let (status, _) = server.request("GET", "/me", Some(&token), None).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn changing_a_password_invalidates_issued_tokens() {
    let server = Server::start().await;
    let token = server.token("carol").await;
    server.connect_with_token(&token).await; // still working

    let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
        .args(["user", "passwd", "carol", "--password", "yet-another-pass"])
        .env("USERS_DB", &server.users_db)
        .output()
        .expect("justcallctl runs");
    assert!(out.status.success());

    // A token issued before the password change is no good for the socket or for
    // extending the session.
    let Err(err) = server.connect_with_header(&token).await else {
        panic!("the old token must not connect");
    };
    assert!(err.contains("401"), "{err}");

    let (status, body) = server
        .request("POST", "/auth/refresh", Some(&token), None)
        .await;
    assert_eq!(status, 401);
    assert_eq!(body["code"], json!("token_expired"));

    // With the new password signing in works.
    let (status, _) = server.login("carol", "yet-another-pass").await;
    assert_eq!(status, 200);
}

// --------------------------------------------------------- the /users directory

#[tokio::test]
async fn directory_lists_mutual_contacts_only() {
    let server = Server::start().await;

    let (status, _) = server.request("GET", "/users", None, None).await;
    assert_eq!(status, 401, "the directory is not for anonymous callers");

    // An ordinary user has access — unlike with /admin/*.
    let (status, body) = server.get_as("/users", "alice").await;
    assert_eq!(status, 200, "{body}");

    let names: Vec<&str> = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["userId"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["bob", "carol", "root"],
        "one must not be in one's own list"
    );
    assert_eq!(body["count"], json!(3));

    // Only what is needed for a call goes out.
    let bob = &body["users"][0];
    assert_eq!(bob["online"], json!(false));
    assert_eq!(
        bob["phone"],
        json!(seeded_phone("bob").as_str()),
        "the number is the one in the caller's address book"
    );
    assert!(
        bob.get("busy").is_none(),
        "busy state is not shown in the directory at all"
    );
    assert!(
        bob.get("role").is_none(),
        "a subscriber's role is nobody's business"
    );
    assert!(bob.get("callId").is_none());
    assert!(!body.to_string().contains("$argon2"));
}

/// The main rule: until both sides have written each other's numbers down the
/// list holds nobody — and no call goes through either.
#[tokio::test]
async fn a_one_sided_contact_shows_nothing() {
    let server = Server::start().await;
    let token = server.token("alice").await;

    // We start from a clean slate: alice forgets everyone she was given.
    for peer in ["bob", "carol", "root"] {
        let (status, _) = server
            .request(
                "DELETE",
                "/me/contacts",
                Some(&token),
                Some(json!({ "phone": seeded_phone(peer).as_str() })),
            )
            .await;
        assert_eq!(status, 200);
    }

    let (_, body) = server.get_as("/users", "alice").await;
    assert_eq!(
        body["count"],
        json!(0),
        "no contacts of her own are left: {body}"
    );

    // bob still has alice's number written down — and it gets him nothing.
    let (_, body) = server.get_as("/users", "bob").await;
    let names: Vec<&str> = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["userId"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["carol", "root"], "alice vanished for him too");

    // And a one-sided call does not go through: the answer is exactly the same as
    // for a call to a non-existent subscriber.
    let mut bob = server.connect("bob").await;
    bob.expect("ready").await;
    bob.send(json!({"type":"invite","callId":call_id(),"to":"alice","sdp":"v=0 offer"}))
        .await;
    assert_eq!(bob.expect("error").await["code"], json!("user_offline"));

    // Reciprocity returns — and so does the link.
    let (status, _) = server
        .request(
            "POST",
            "/me/contacts",
            Some(&token),
            Some(json!({ "phone": seeded_phone("bob").as_str() })),
        )
        .await;
    assert_eq!(status, 200);

    let (_, body) = server.get_as("/users", "alice").await;
    assert_eq!(body["users"][0]["userId"], json!("bob"));
    assert_eq!(body["count"], json!(1));
}

/// Busy state is invisible in the directory: otherwise two "busy" rows side by
/// side would betray that those two are talking to each other.
#[tokio::test]
async fn the_directory_never_reveals_who_is_busy() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;

    let (_, body) = server.get_as("/users", "alice").await;
    let bob_row = |body: &Value| body["users"][0].clone();
    assert_eq!(bob_row(&body)["userId"], json!("bob"));
    assert_eq!(bob_row(&body)["online"], json!(true));

    // A call is under way — and from the outside nothing shows.
    let id = invite(&mut alice, &mut bob, "bob").await;
    let (_, body) = server.get_as("/users", "carol").await;
    assert!(
        !body.to_string().contains("busy"),
        "neither a field nor a hint of busy state: {body}"
    );
    for row in body["users"].as_array().unwrap() {
        assert_eq!(
            row["online"],
            json!(row["userId"] == json!("alice") || row["userId"] == json!("bob")),
            "only presence is visible: {row}"
        );
    }

    // There is exactly one way to learn about busy state — by calling.
    let mut carol = server.connect("carol").await;
    carol.expect("ready").await;
    carol
        .send(json!({"type":"invite","callId":call_id(),"to":"bob","sdp":"v=0 offer"}))
        .await;
    assert_eq!(carol.expect("error").await["code"], json!("busy"));

    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    bob.expect("ended").await;

    // Whoever disconnects goes offline — presence may be shown.
    drop(bob);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (_, body) = server.get_as("/users", "alice").await;
    assert_eq!(bob_row(&body)["userId"], json!("bob"));
    assert_eq!(bob_row(&body)["online"], json!(false));
}

#[tokio::test]
async fn a_dropped_participant_holds_the_line_until_the_grace_period_ends() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    invite(&mut alice, &mut bob, "bob").await;

    drop(bob);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The call is still alive, but all the directory shows for it is offline.
    let (_, body) = server.get_as("/users", "carol").await;
    let row = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["userId"] == json!("bob"))
        .expect("bob is in the directory")
        .clone();
    assert_eq!(row["online"], json!(false));

    // The call does not go through, and the reason is "offline": on an invite that
    // is checked before busy state.
    let mut carol = server.connect("carol").await;
    carol.expect("ready").await;
    carol
        .send(json!({"type":"invite","callId":call_id(),"to":"bob","sdp":"v=0 offer"}))
        .await;
    assert_eq!(carol.expect("error").await["code"], json!("user_offline"));
}

#[tokio::test]
async fn directory_hides_blocked_users() {
    let server = Server::start().await;
    server.token("alice").await;

    Store::open(&server.users_db)
        .unwrap()
        .set_disabled(&UserId::new("carol").unwrap(), true)
        .unwrap();

    let (_, body) = server.get_as("/users", "alice").await;
    let names: Vec<&str> = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["userId"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["bob", "root"],
        "a disabled user cannot be reached"
    );
}

#[tokio::test]
async fn a_call_placed_from_the_directory_goes_through() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;

    // Exactly what the client does: takes a name from the directory and calls it.
    let (_, body) = server.get_as("/users", "alice").await;
    let peer = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["online"] == json!(true))
        .expect("there is somebody to call")["userId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(peer, "bob");

    let id = invite(&mut alice, &mut bob, &peer).await;
    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;
}

// ------------------------------------------------ one's own number and contacts

#[tokio::test]
async fn a_number_can_be_set_changed_and_taken_away() {
    let server = Server::start().await;
    let token = server.token("alice").await;
    let put = |phone: Value| {
        server.request(
            "PUT",
            "/me/phone",
            Some(&token),
            Some(json!({ "phone": phone })),
        )
    };

    let (status, body) = server.request("GET", "/me", Some(&token), None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["userId"], json!("alice"));
    assert_eq!(body["phone"], json!(seeded_phone("alice").as_str()));

    // Only the digits matter: brackets and spaces are decoration.
    let (status, body) = put(json!("+7 (900) 765-43-21")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["phone"], json!("79007654321"));

    // There is no ownership check at all — but somebody else's number is taken.
    let (status, body) = put(json!(seeded_phone("bob").as_str())).await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], json!("phone_taken"));

    // Garbage is cut off while parsing the request.
    let (status, body) = put(json!("not a number")).await;
    assert_eq!(status, 400, "{body}");

    // A cleared number removes the subscriber everywhere: nobody can add them.
    let (status, body) = put(Value::Null).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["phone"], json!(null));

    let (_, body) = server.get_as("/users", "alice").await;
    assert_eq!(body["count"], json!(0));
    let (_, body) = server.get_as("/users", "bob").await;
    assert!(!body.to_string().contains("alice"), "{body}");
}

#[tokio::test]
async fn the_contact_list_says_nothing_about_who_is_registered() {
    let server = Server::start().await;
    let token = server.token("carol").await;
    let post = |phone: &str| {
        server.request(
            "POST",
            "/me/contacts",
            Some(&token),
            Some(json!({ "phone": phone })),
        )
    };

    // A number with no account behind it is added exactly like a real one:
    // otherwise the book would become a way to check who is registered here.
    let (status, body) = post("+7 999 000-11-22").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["changed"], json!(true));
    assert!(
        body["contacts"]
            .as_array()
            .unwrap()
            .contains(&json!("79990001122"))
    );

    let (status, body) = post("79990001122").await;
    assert_eq!(status, 200);
    assert_eq!(body["changed"], json!(false), "a repeat is not an error");

    let (status, body) = server
        .request("GET", "/me/contacts", Some(&token), None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        body["count"],
        json!(4),
        "three created accounts plus a non-existent one"
    );

    let (status, body) = server
        .request(
            "DELETE",
            "/me/contacts",
            Some(&token),
            Some(json!({ "phone": "79990001122" })),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(body["changed"], json!(true));
    assert_eq!(body["count"], json!(3));

    // Somebody else's book is out of reach: the endpoint is always about the
    // holder of the token.
    let (_, body) = server
        .request("GET", "/me/contacts", Some(&token), None)
        .await;
    let (_, other) = server.get_as("/me/contacts", "alice").await;
    assert_ne!(body["contacts"], other["contacts"]);
}

#[tokio::test]
async fn contacts_need_a_token() {
    let server = Server::start().await;
    for (method, path) in [
        ("GET", "/me"),
        ("GET", "/me/contacts"),
        ("PUT", "/me/phone"),
        ("POST", "/me/contacts"),
        ("DELETE", "/me/contacts"),
    ] {
        let body = json!({ "phone": "79001234567" });
        let (status, _) = server.request(method, path, None, Some(body)).await;
        assert_eq!(status, 401, "{method} {path}");
    }
}

// -------------------------------------------------------------- push tokens

#[tokio::test]
async fn a_push_token_is_registered_and_taken_back() {
    let server = Server::start().await;
    let token = server.token("alice").await;

    let (status, body) = server
        .request(
            "POST",
            "/me/push-token",
            Some(&token),
            Some(json!({ "token": "device-alice-1", "platform": "android" })),
        )
        .await;
    assert_eq!(status, 204, "{body}");

    // A repeat is not an error: FCM rotates the token whenever it likes, and the
    // client sends it on every sign-in.
    let (status, _) = server
        .request(
            "POST",
            "/me/push-token",
            Some(&token),
            Some(json!({ "token": "device-alice-1", "platform": "android" })),
        )
        .await;
    assert_eq!(status, 204);

    // The platform is optional: there is no other client yet.
    let (status, _) = server
        .request(
            "POST",
            "/me/push-token",
            Some(&token),
            Some(json!({ "token": "device-alice-2" })),
        )
        .await;
    assert_eq!(status, 204);

    let (status, _) = server
        .request(
            "DELETE",
            "/me/push-token",
            Some(&token),
            Some(json!({ "token": "device-alice-1" })),
        )
        .await;
    assert_eq!(status, 204);

    // Removing an unknown token is a success too: the endpoint is idempotent, and
    // "no such token" must not reveal whose it is.
    let (status, _) = server
        .request(
            "DELETE",
            "/me/push-token",
            Some(&token),
            Some(json!({ "token": "device-of-someone-else" })),
        )
        .await;
    assert_eq!(status, 204);
}

#[tokio::test]
async fn a_push_token_is_checked_before_it_reaches_the_database() {
    let server = Server::start().await;
    let token = server.token("bob").await;

    for bad in [json!(""), json!("   "), json!("with a space inside")] {
        let (status, body) = server
            .request(
                "POST",
                "/me/push-token",
                Some(&token),
                Some(json!({ "token": bad })),
            )
            .await;
        assert_eq!(status, 400, "{bad} → {body}");
        assert_eq!(body["code"], json!("bad_request"));
    }

    // An unknown platform is cut off while parsing the request.
    let (status, _) = server
        .request(
            "POST",
            "/me/push-token",
            Some(&token),
            Some(json!({ "token": "device-bob-1", "platform": "symbian" })),
        )
        .await;
    assert_eq!(status, 422);

    for method in ["POST", "DELETE"] {
        let (status, _) = server
            .request(
                method,
                "/me/push-token",
                None,
                Some(json!({ "token": "device-bob-1" })),
            )
            .await;
        assert_eq!(status, 401, "{method} without a token");
    }
}

/// §9.2: a call to someone who holds no connection is refused at once — the
/// server has no other way to reach them.
#[tokio::test]
async fn an_offline_callee_is_user_offline() {
    let server = Server::start().await;

    let mut alice = server.connect("alice").await;
    alice.expect("ready").await;

    alice
        .send(json!({"type":"invite","callId":call_id(),"to":"bob","sdp":"v=0 offer"}))
        .await;

    let msg = alice.expect("error").await;
    assert_eq!(msg["code"], json!("user_offline"));
    assert_eq!(server.live_calls().await, 0, "no call is created");
}

// ------------------------------------------------------------------ admin API

#[tokio::test]
async fn admin_endpoints_require_the_admin_role() {
    let server = Server::start().await;

    for path in ["/admin/users", "/admin/calls"] {
        let (status, _) = server.request("GET", path, None, None).await;
        assert_eq!(status, 401, "{path} without a token");

        let (status, body) = server.get_as(path, "alice").await;
        assert_eq!(status, 403, "{path} as an ordinary user");
        assert_eq!(body["code"], json!("forbidden"));

        let (status, body) = server.get_as(path, "root").await;
        assert_eq!(status, 200, "{path} as an admin: {body}");
    }
}

#[tokio::test]
async fn admin_sees_the_live_call() {
    let server = Server::start().await;
    // The admin signs in beforehand: that costs one argon2, and a call only lives
    // for RING_TIMEOUT.
    server.token("root").await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    let (_, body) = server.get_as("/admin/calls", "root").await;
    assert_eq!(body["count"], json!(1));
    let call = &body["calls"][0];
    assert_eq!(call["callId"], json!(id));
    assert_eq!(call["caller"], json!("alice"));
    assert_eq!(call["callee"], json!("bob"));
    assert_eq!(call["status"], json!("inviting"));
    assert_eq!(
        call["talkMs"],
        Value::Null,
        "the conversation has not started"
    );
    assert!(call["callerOnline"].as_bool().unwrap());
    assert!(call["startedAt"].as_u64().unwrap() > 0);

    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;
    bob.send(json!({"type":"connected","callId":id})).await;
    alice.expect_silence().await; // "connected" has already been handled

    let (_, body) = server.get_as("/admin/calls", "root").await;
    let call = &body["calls"][0];
    assert_eq!(call["status"], json!("active"));
    assert!(call["talkMs"].is_u64(), "an active call has a duration");
    assert!(call["ageMs"].as_u64().unwrap() >= call["talkMs"].as_u64().unwrap());

    // The drop is visible to the administrator before the grace period expires.
    drop(bob);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (_, body) = server.get_as("/admin/calls", "root").await;
    assert!(!body["calls"][0]["calleeOnline"].as_bool().unwrap());

    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    let (_, body) = server.get_as("/admin/calls", "root").await;
    assert_eq!(body["count"], json!(0));
}

#[tokio::test]
async fn admin_sees_every_user_and_who_is_online() {
    let server = Server::start().await;
    server.token("root").await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    let (_, body) = server.get_as("/admin/users", "root").await;
    // carol exists but is not connected — offline users are visible too.
    assert_eq!(body["count"], json!(4));
    let by_id: HashMap<&str, &Value> = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| (u["userId"].as_str().unwrap(), u))
        .collect();

    assert_eq!(by_id["alice"]["online"], json!(true));
    assert_eq!(by_id["alice"]["role"], json!("user"));
    assert_eq!(by_id["alice"]["callId"], json!(id));
    assert_eq!(by_id["alice"]["disabled"], json!(false));
    assert!(by_id["alice"]["createdAt"].as_u64().unwrap() > 0);

    assert_eq!(by_id["carol"]["online"], json!(false));
    assert_eq!(by_id["carol"]["callId"], Value::Null);
    assert_eq!(by_id["root"]["role"], json!("admin"));

    // Password hashes are never handed out, under any circumstances.
    assert!(!body.to_string().contains("$argon2"));
    assert!(!body.to_string().contains(PASSWORD));
}

#[tokio::test]
async fn happy_path_call() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    bob.send(json!({"type":"ringing","callId":id})).await;
    assert_eq!(alice.expect("ringing").await["callId"], json!(id));

    // Trickle ICE starts before the answer.
    alice
        .send(json!({"type":"candidate","callId":id,
                     "candidate":{"candidate":"candidate:1 1 udp 1 10.0.0.1 1 typ relay",
                                  "sdpMid":"0","sdpMLineIndex":0,"usernameFragment":"abcd"}}))
        .await;
    let relayed = bob.expect("candidate").await;
    assert_eq!(relayed["candidate"]["sdpMid"], json!("0"));
    assert_eq!(relayed["candidate"]["usernameFragment"], json!("abcd"));

    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    let accepted = alice.expect("accepted").await;
    assert_eq!(accepted["sdp"], json!("v=0 answer"));

    bob.send(json!({"type":"candidate","callId":id,
                    "candidate":{"candidate":"candidate:2 1 udp 1 10.0.0.2 2 typ relay"}}))
        .await;
    alice.expect("candidate").await;

    alice.send(json!({"type":"connected","callId":id})).await;
    bob.send(json!({"type":"connected","callId":id})).await;
    assert_eq!(server.live_calls().await, 1);

    alice
        .send(json!({"type":"hangup","callId":id,"reason":"hangup"}))
        .await;
    assert_eq!(bob.expect("ended").await["reason"], json!("hangup"));
    assert_eq!(alice.expect("ended").await["reason"], json!("hangup"));

    assert_eq!(server.live_calls().await, 0);
}

#[tokio::test]
async fn reject_declined_and_cancel() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;

    let id = invite(&mut alice, &mut bob, "bob").await;
    bob.send(json!({"type":"reject","callId":id,"reason":"declined"}))
        .await;
    assert_eq!(alice.expect("ended").await["reason"], json!("declined"));
    bob.expect("ended").await;

    // A cancel before the answer — cancelled goes to both sides.
    let id = invite(&mut alice, &mut bob, "bob").await;
    bob.send(json!({"type":"ringing","callId":id})).await;
    alice.expect("ringing").await;
    alice.send(json!({"type":"hangup","callId":id})).await;
    assert_eq!(bob.expect("ended").await["reason"], json!("cancelled"));
    assert_eq!(alice.expect("ended").await["reason"], json!("cancelled"));

    assert_eq!(server.live_calls().await, 0);
}

#[tokio::test]
async fn ring_timeout_fires_after_the_configured_budget() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    // Moving to Ringing does not extend the budget (RING_TIMEOUT_SECS=2 from creation).
    bob.send(json!({"type":"ringing","callId":id})).await;
    alice.expect("ringing").await;

    let started = std::time::Instant::now();
    assert_eq!(alice.expect("ended").await["reason"], json!("timeout"));
    assert_eq!(bob.expect("ended").await["reason"], json!("timeout"));
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(2500),
        "the budget has to count from the call's creation, waited {elapsed:?}"
    );
    assert_eq!(server.live_calls().await, 0);
}

#[tokio::test]
async fn connect_timeout_when_media_never_arrives() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;

    assert_eq!(alice.expect("ended").await["reason"], json!("timeout"));
    assert_eq!(bob.expect("ended").await["reason"], json!("timeout"));
}

#[tokio::test]
async fn busy_offline_and_self_call() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    let mut carol = server.connect("carol").await;
    carol.expect("ready").await;

    let id = invite(&mut alice, &mut bob, "bob").await;

    // §9.3: calling a busy user does not touch the current call.
    carol
        .send(json!({"type":"invite","callId":call_id(),"to":"bob","sdp":"v=0"}))
        .await;
    assert_eq!(carol.expect("error").await["code"], json!("busy"));
    bob.expect_silence().await;

    // §9.7 does not apply here: the call is alive.
    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    bob.expect("ended").await;

    // §9.2: the callee is not in the registry.
    alice
        .send(json!({"type":"invite","callId":call_id(),"to":"dave","sdp":"v=0"}))
        .await;
    assert_eq!(alice.expect("error").await["code"], json!("user_offline"));

    // A call to oneself.
    alice
        .send(json!({"type":"invite","callId":call_id(),"to":"alice","sdp":"v=0"}))
        .await;
    assert_eq!(alice.expect("error").await["code"], json!("self_call"));

    assert_eq!(server.live_calls().await, 0);
}

#[tokio::test]
async fn simultaneous_hangup_produces_no_errors() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;

    alice.send(json!({"type":"hangup","callId":id})).await;
    bob.send(json!({"type":"hangup","callId":id})).await;

    assert_eq!(alice.expect("ended").await["reason"], json!("hangup"));
    assert_eq!(bob.expect("ended").await["reason"], json!("hangup"));

    // A repeated hangup is ignored silently — no error, no second ended.
    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect_silence().await;
    bob.expect_silence().await;
    assert_eq!(server.live_calls().await, 0);
}

#[tokio::test]
async fn garbage_does_not_break_the_connection() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;

    for garbage in [
        "not json at all",
        "{}",
        "{\"type\":\"teleport\"}",
        "{\"type\":\"ringing\"}",
        "{\"type\":\"ringing\",\"callId\":\"not-a-uuid\"}",
        "{\"type\":\"invite\",\"callId\":\"not-a-uuid\",\"to\":\"BOB\",\"sdp\":\"v=0\"}",
        "[]",
    ] {
        alice.send_raw(garbage).await;
        assert_eq!(
            alice.expect("error").await["code"],
            json!("bad_request"),
            "on input {garbage}"
        );
    }

    // The connection is alive and fully operational.
    let id = invite(&mut alice, &mut bob, "bob").await;
    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    bob.expect("ended").await;
}

#[tokio::test]
async fn oversized_frame_closes_the_connection() {
    let server = Server::start().await;
    let mut alice = server.connect("alice").await;
    alice.expect("ready").await;

    let huge = "x".repeat(66_000); // > MAX_MSG_BYTES
    alice
        .send(json!({"type":"invite","callId":call_id(),"to":"bob","sdp":huge}))
        .await;
    assert_eq!(alice.expect_closed().await, Some(1009));

    // The server is alive.
    assert_eq!(server.health().await["status"], json!("ok"));
}

#[tokio::test]
async fn second_connection_replaces_the_first_and_restores_the_call() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;
    bob.send(json!({"type":"connected","callId":id})).await;
    // Messages from one connection are handled in order: once the candidate has
    // reached Alice, `connected` has certainly been accounted for.
    bob.send(json!({"type":"candidate","callId":id,
                    "candidate":{"candidate":"candidate:1 1 udp 1 10.0.0.2 1 typ relay"}}))
        .await;
    alice.expect("candidate").await;

    let mut bob2 = server.connect("bob").await;

    assert_eq!(bob.expect("closed").await["reason"], json!("replaced"));
    let ready = bob2.expect("ready").await;
    assert_eq!(
        ready["activeCall"],
        json!({"callId": id, "peer": "alice", "status": "active", "role": "callee"})
    );

    // The call is not interrupted, signalling works over the new connection.
    alice.expect_silence().await;
    bob2.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    bob2.expect("ended").await;
}

#[tokio::test]
async fn short_outage_keeps_the_call_alive() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;
    alice.send(json!({"type":"connected","callId":id})).await;

    // The outage is noticeably shorter than RECONNECT_GRACE_SECS=2.
    drop(bob);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(server.live_calls().await, 1);

    let mut bob = server.connect("bob").await;
    let ready = bob.expect("ready").await;
    assert_eq!(ready["activeCall"]["callId"], json!(id));
    assert_eq!(ready["activeCall"]["status"], json!("active"));
    alice.expect_silence().await;

    // A late grace timer must not kill the restored call.
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(server.live_calls().await, 1);

    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    bob.expect("ended").await;
}

#[tokio::test]
async fn long_outage_ends_the_call_with_peer_offline() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;

    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;
    alice.send(json!({"type":"connected","callId":id})).await;

    drop(bob);
    assert_eq!(alice.expect("ended").await["reason"], json!("peer_offline"));

    assert_eq!(server.live_calls().await, 0);
    assert_eq!(
        server.online_users().await,
        1,
        "the record about Bob must not leak"
    );
}

/// The last item of §16: registry records do not leak.
#[tokio::test]
async fn the_registry_empties_after_a_call() {
    let server = Server::start().await;
    assert_eq!(server.live_calls().await, 0);
    assert_eq!(server.online_users().await, 0);

    let (mut alice, mut bob) = pair(&server).await;
    let id = invite(&mut alice, &mut bob, "bob").await;
    assert_eq!(server.live_calls().await, 1);
    assert_eq!(server.online_users().await, 2);

    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    bob.expect("ended").await;
    drop(alice);
    drop(bob);

    for _ in 0..40 {
        if server.live_calls().await == 0 && server.online_users().await == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "the registry did not empty out: {} calls, {} online",
        server.live_calls().await,
        server.online_users().await
    );
}

/// `/healthz` is open to the world and therefore says nothing beyond "alive".
///
/// A call counter on an open endpoint would betray the fact of a conversation: an
/// observer polls it and sees when somebody in the system is talking. That is
/// exactly the knowledge the visibility rule hides by keeping busy state out of
/// the directory.
#[tokio::test]
async fn healthz_tells_nothing_but_ok() {
    let server = Server::start().await;
    assert_eq!(server.health().await, json!({"status":"ok"}));

    let (mut alice, mut bob) = pair(&server).await;
    let _id = invite(&mut alice, &mut bob, "bob").await;

    assert_eq!(
        server.health().await,
        json!({"status":"ok"}),
        "a call is under way, and the open endpoint says nothing about it"
    );
}
