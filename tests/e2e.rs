//! Сценарии приёмки (§16) поверх настоящего процесса сервера и настоящих
//! WebSocket-соединений. Медиа здесь нет — проверяется только сигналинг.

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
/// Пауза, за которую «ничего не пришло» становится достоверным утверждением.
const QUIET: Duration = Duration::from_millis(250);
/// Общий пароль тестовых учёток.
const PASSWORD: &str = "test-password-1234";

// ------------------------------------------------------------------ сервер

struct Server {
    child: Child,
    port: u16,
    users_db: PathBuf,
    /// argon2 считается медленно, поэтому токен на логин берётся один раз.
    tokens: Mutex<HashMap<String, String>>,
}

impl Server {
    /// Таймауты укорочены, чтобы сценарии с ожиданием проходили за секунды.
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

    /// `secrets = false` — сервер запускается без `JWT_SECRET`/`TURN_SECRET`
    /// и должен сгенерировать их сам; `cwd` тогда обязан быть временным,
    /// иначе тест допишет секреты в рабочий `.env` разработчика.
    ///
    /// `extra` перекрывает окружение — так проверяются флаги вроде `DEBUG_UI`.
    async fn start_with(
        port: u16,
        users_db: PathBuf,
        cwd: &Path,
        secrets: bool,
        extra: &[(&str, &str)],
    ) -> Server {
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
            .env("USERS_DB", &users_db)
            .env("JWT_TTL_SECS", "3600")
            .env("MAX_MSG_BYTES", "65536")
            .env("PUBLIC_URL", format!("http://127.0.0.1:{port}"))
            .env("RUST_LOG", "warn")
            // Переменные окружения перекрывают .env: dotenvy не затирает уже
            // выставленное, так что настройки разработчика тестам не мешают.
            .current_dir(cwd)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());

        if secrets {
            command
                .env("TURN_SECRET", "test-secret")
                .env("JWT_SECRET", "e2e-secret-key-of-sufficient-length");
        } else {
            // Наследование от `cargo test` испортило бы весь смысл проверки.
            command.env_remove("TURN_SECRET").env_remove("JWT_SECRET");
        }
        for (key, value) in extra {
            command.env(key, value);
        }

        let child = command.spawn().expect("server binary starts");
        let server = Server {
            child,
            port,
            users_db,
            tokens: Mutex::new(HashMap::new()),
        };
        server.await_ready().await;
        server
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

    /// Свой мини-клиент: тащить ради четырёх запросов настоящий — перебор.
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

    /// Ответ целиком, вместе с заголовками.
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

    /// JWT тестового пользователя; кешируется, argon2 быстрым не бывает.
    async fn token(&self, login: &str) -> String {
        if let Some(token) = self.tokens.lock().await.get(login) {
            return token.clone();
        }
        let (status, body) = self.login(login, PASSWORD).await;
        assert_eq!(status, 200, "не удалось войти как {login}: {body}");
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

    /// Сколько звонков живёт прямо сейчас.
    ///
    /// Через `/admin/calls`, а не через `/healthz`: счётчиков в открытой ручке
    /// больше нет — по «звонков: 1» видно, что кто-то разговаривает.
    async fn live_calls(&self) -> u64 {
        let (status, body) = self.get_as("/admin/calls", "root").await;
        assert_eq!(status, 200, "{body}");
        body["count"].as_u64().expect("count")
    }

    /// Сколько пользователей подключено.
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

    /// Боевой путь: токен в заголовке. `?token=` живёт только под `DEBUG_UI`
    /// и проверяется отдельно — см. `query_token_needs_debug_ui`.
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

    /// Подключение с токеном в query-строке — так делает отладочная страница.
    async fn connect_with_query(&self, token: &str) -> Result<Client, String> {
        let url = format!("ws://127.0.0.1:{}/ws?token={token}", self.port);
        match connect_async(url).await {
            Ok((ws, _)) => Ok(Client { ws }),
            Err(err) => Err(err.to_string()),
        }
    }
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

// -------------------------------------------------- первый запуск на пустом месте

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
    assert!(users_db.exists(), "хранилище должно быть создано само");

    // Пользователей нет — вход невозможен, но это штатный отказ, не падение.
    let (status, body) = server.login("alice", PASSWORD).await;
    assert_eq!(status, 401, "{body}");

    // Так пользователя заводит justcallctl: сервер подхватывает его без
    // перезапуска, потому что следит за файлом.
    let store = Store::open(&users_db).expect("созданная база читается");
    assert!(store.is_empty().unwrap());
    store
        .add(UserId::new("alice").unwrap(), PASSWORD, Role::User)
        .unwrap();

    let mut alice = server.connect("alice").await;
    assert_eq!(alice.expect("ready").await["userId"], json!("alice"));
}

// -------------------------------------------------- первый запуск без секретов

#[tokio::test]
async fn missing_secrets_are_generated_and_survive_a_restart() {
    let port = free_port();
    let users_db = seed_users(port);
    // Каталог обязан быть ВНЕ дерева проекта: dotenvy ищет .env вверх по
    // дереву, и из target/tmp он нашёл бы .env самого репозитория — тест
    // молча дописал бы секреты в рабочий файл разработчика.
    let dir = std::env::temp_dir().join(format!("justcall-firstrun-{port}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("рабочий каталог");
    let env_file = dir.join(".env");

    // Ни JWT_SECRET, ни TURN_SECRET — сервер обязан подняться сам.
    let server = Server::start_with(port, users_db.clone(), &dir, false, &[]).await;
    let token = server.token("alice").await;

    let written = std::fs::read_to_string(&env_file).expect(".env создан");
    let jwt = written
        .lines()
        .find_map(|l| l.strip_prefix("JWT_SECRET="))
        .expect("JWT_SECRET записан");
    let turn = written
        .lines()
        .find_map(|l| l.strip_prefix("TURN_SECRET="))
        .expect("TURN_SECRET записан");
    assert!(jwt.len() >= 32, "слишком короткий ключ: {}", jwt.len());
    assert_ne!(jwt, turn, "секреты обязаны быть независимыми");

    // Креды coturn считаются уже сгенерированным секретом.
    let mut alice = server.connect_with_token(&token).await;
    let ready = alice.expect("ready").await;
    assert!(!ready["turn"]["credential"].as_str().unwrap().is_empty());
    drop(alice);
    drop(server);

    // Перезапуск в том же каталоге: ключ подписи взялся из .env, а значит
    // выданный до перезапуска токен остался действительным.
    // (Хранилище пересоздаём: его удалил Drop предыдущего сервера.)
    let restarted = Server::start_with(port, seed_users(port), &dir, false, &[]).await;
    let mut alice = restarted.connect_with_token(&token).await;
    assert_eq!(alice.expect("ready").await["userId"], json!("alice"));

    let after = std::fs::read_to_string(&env_file).unwrap();
    assert_eq!(
        after.matches("JWT_SECRET=").count(),
        1,
        "второй запуск не должен дописывать секрет заново"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// -------------------------------------------------- битый .env не проходит молча

/// Значение с пробелом без кавычек обрывает разбор `.env` у dotenvy на этой
/// строке — все переменные дальше по файлу тихо остаются умолчаниями. Раньше
/// главная функция глотала эту ошибку и поднимала сервер как ни в чём не
/// бывало; теперь — отказывает, а не отдаёт `null` там, где должно быть имя
/// сервера.
#[tokio::test]
async fn a_malformed_env_file_refuses_to_start() {
    let dir = std::env::temp_dir().join(format!("justcall-badenv-{}", free_port()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("рабочий каталог");
    std::fs::write(
        dir.join(".env"),
        "DISPLAY_NAME=Тестовый сервер\nADMIN_DISPLAY_NAME=frum\n",
    )
    .expect(".env написан");

    let output = Command::new(env!("CARGO_BIN_EXE_justcall"))
        .current_dir(&dir)
        .env_remove("TURN_SECRET")
        .env_remove("JWT_SECRET")
        .output()
        .expect("процесс запускается и завершается");

    assert!(
        !output.status.success(),
        "сервер с битым .env обязан отказать, а не подняться на умолчаниях"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LineParse") || stderr.contains(".env"),
        "сообщение должно указывать на .env: {stderr}"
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

/// Хранилище на свой экземпляр сервера: тесты идут параллельно и правят его.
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

    // Все знакомы со всеми: видимость взаимная, и без записных книжек
    // сценарии звонков не начинались бы вовсе.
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

/// Учётки, заводимые в каждой базе. Порядок важен только для номеров.
const SEEDED: &[&str] = &["alice", "bob", "carol", "root"];

/// Номер тестовой учётки: `7900000001` у первой, и так по списку.
fn seeded_phone(login: &str) -> Phone {
    let n = SEEDED
        .iter()
        .position(|p| *p == login)
        .expect("учётка из списка");
    Phone::new(&format!("790000000{}", n + 1)).expect("valid phone")
}

// ------------------------------------------------------------------ клиент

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

    /// Следующее прикладное сообщение (ping/pong прозрачны).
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

    /// Убеждается, что за [`QUIET`] ничего не пришло.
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

    /// Ждёт закрытия сокета сервером; возвращает код из Close-кадра.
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

/// Alice и Bob подключены, `ready` уже вычитан.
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

// ------------------------------------------------------------------ сценарии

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

    // Секрет не утекает наружу ни в каком виде.
    assert!(!ready.to_string().contains("test-secret"));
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

    // Токен, подписанный другим ключом, ничем не лучше мусора.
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
    // Пароль не возвращается ни в каком виде.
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

    // Несуществующий логин отвечает ровно тем же — перечислить учётки нельзя.
    let (status, unknown) = server.login("nobody", "wrong-password").await;
    assert_eq!(status, 401);
    assert_eq!(unknown, body);

    // Логин не по формату — это ошибка запроса, а не отказ в доступе.
    let (status, body) = server.login("Alice!", PASSWORD).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], json!("bad_request"));
}

#[tokio::test]
async fn brute_force_is_rate_limited() {
    let server = Server::start().await;

    for attempt in 0..10 {
        let (status, _) = server.login("carol", "wrong-password").await;
        assert_eq!(status, 401, "попытка {attempt}");
    }
    let (status, body) = server.login("carol", "wrong-password").await;
    assert_eq!(status, 429);
    assert_eq!(body["code"], json!("rate_limited"));

    // Даже с верным паролем: лимит на логин, пока окно не истечёт.
    let (status, _) = server.login("carol", PASSWORD).await;
    assert_eq!(status, 429);
    // Соседняя учётка не задета.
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
    server.connect_with_token(&token).await; // токен рабочий

    Store::open(&server.users_db)
        .unwrap()
        .set_disabled(&UserId::new("carol").unwrap(), true)
        .unwrap();

    // Сервер перечитывает хранилище сам, рестарт не нужен.
    let Err(err) = server.connect_with_header(&token).await else {
        panic!("disabled user must not connect");
    };
    assert!(err.contains("401"), "expected HTTP 401, got {err}");

    let (status, _) = server.login("carol", PASSWORD).await;
    assert_eq!(status, 401, "заблокированный не должен входить и по паролю");
}

// ------------------------------------------------------ регистрация по приглашению

/// Выпускает приглашение так же, как это делает администратор, и возвращает
/// сам токен (из ссылки вида `https://host/i#<токен>`).
fn issue_invite(server: &Server, role: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
        .args(["invite", "create", "--by", "root", "--role", role])
        .env("USERS_DB", &server.users_db)
        .output()
        .expect("justcallctl runs");
    assert!(
        out.status.success(),
        "invite create упало: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let link = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    link.rsplit('#').next().expect("токен в якоре").to_owned()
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

    // Регистрация сразу даёт рабочий токен — отдельный вход не нужен.
    let token = body["token"].as_str().unwrap().to_owned();
    let mut ivanov = server.connect_with_token(&token).await;
    assert_eq!(ivanov.expect("ready").await["userId"], json!("ivanov"));

    // И обычный вход по паролю тоже работает.
    let (status, _) = server.login("ivanov", "brand-new-password").await;
    assert_eq!(status, 200);

    // Но никого он пока не видит и никому не виден: номера у него нет.
    let (_, body) = server.request("GET", "/users", Some(&token), None).await;
    assert_eq!(body["count"], json!(0), "{body}");
    let (_, body) = server.get_as("/users", "alice").await;
    assert!(!body.to_string().contains("ivanov"), "{body}");

    // Связь появляется, когда номера вписаны с обеих сторон.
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

    // Второй учётки не появилось.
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
            Some(json!({"token": "никогда-не-выпускался"})),
        )
        .await;
    assert_eq!(status, 404);
    assert_eq!(body["code"], json!("invite_invalid"));

    let token = issue_invite(&server, "user");
    let redeem = |login: &str, password: &str| {
        let body = json!({"token": token, "login": login, "password": password});
        server.request("POST", "/invites/redeem", None, Some(body))
    };

    // Занятый логин и слабый пароль — разные экраны у клиента.
    let (status, body) = redeem("alice", "brand-new-password").await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], json!("login_taken"));

    let (status, body) = redeem("ivanov", "short").await;
    assert_eq!(status, 400);
    assert_eq!(body["code"], json!("weak_password"));

    let (status, body) = redeem("Ivanov!", "brand-new-password").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], json!("bad_request"));

    // Ни одна из осечек не сожгла приглашение.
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
    // Освобождаем место: `root` из seed_users — единственный админ, а его
    // теперь ровно столько же, сколько может быть — один.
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

    // Роль настоящая: админские ручки открылись.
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

// ------------------------------------------------- один админ, и он главный

/// Второй `--role admin` не выпустить, пока первый администратор на месте.
#[tokio::test]
async fn a_second_admin_invite_is_refused_while_one_exists() {
    let server = Server::start().await;
    let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
        .args(["invite", "create", "--by", "root", "--role", "admin"])
        .env("USERS_DB", &server.users_db)
        .output()
        .expect("justcallctl runs");
    assert!(!out.status.success(), "второй invite --role admin прошёл");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("only one admin"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Ссылку с ролью admin могли выпустить, пока админа не было; если он
/// тем временем появился другим путём, погашение отказывает, а не
/// заводит второго.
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

// ------------------------------------------- приглашения из самого приложения

/// Любой вошедший зовёт кого-то сам, без администратора и без `justcallctl`.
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
    // Даже если приглашение выпустил бы админ, роль самостоятельного
    // приглашения — всегда `user`: наделать себе администраторов так нельзя.
    assert_eq!(body["role"], json!("user"));

    let dave_token = body["token"].as_str().unwrap().to_owned();
    let mut dave = server.connect_with_token(&dave_token).await;
    assert_eq!(dave.expect("ready").await["userId"], json!("dave"));
}

/// Без токена ссылку не выпустить — ручка не для анонимов.
#[tokio::test]
async fn self_issued_invites_need_a_token() {
    let server = Server::start().await;
    let (status, _) = server.request("POST", "/me/invites", None, None).await;
    assert_eq!(status, 401);
}

/// Тот же принцип, что и у смены номера: перебор ограничен окном, а не
/// учётной записью целиком.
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
    assert!(refused >= 1, "перебор приглашений не был остановлен");

    // Лимит бьёт по конкретной ручке, а не по учётной записи целиком.
    let (status, _) = server.request("GET", "/me", Some(&token), None).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn the_invite_page_keeps_the_token_out_of_the_request() {
    let server = Server::start().await;
    let (status, _) = server.request("GET", "/i", None, None).await;
    assert_eq!(status, 200, "страница приглашения должна отдаваться");

    // Токен живёт в якоре, поэтому сервер его в запросе не видит вовсе —
    // страница достаёт его из location.hash и шлёт в теле POST.
    let (status, _) = server.request("GET", "/i#anything", None, None).await;
    assert_eq!(status, 200);

    // App Links не настроены — это нормальное состояние до появления клиента.
    let (status, _) = server
        .request("GET", "/.well-known/assetlinks.json", None, None)
        .await;
    assert_eq!(status, 404);
}

// --------------------------------------------------------- /server-info

/// Без токена ручка не отвечает — это не экран логина, а информация для уже
/// вошедшего клиента.
#[tokio::test]
async fn server_info_needs_a_token() {
    let server = Server::start().await;
    let (status, _) = server.request("GET", "/server-info", None, None).await;
    assert_eq!(status, 401);
}

/// По умолчанию имя сервера выводится из `PUBLIC_URL`, а контакт
/// администратора пуст, если его не задали.
#[tokio::test]
async fn server_info_reports_defaults() {
    let server = Server::start().await;
    let (status, body) = server.get_as("/server-info", "alice").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["server_name"], json!("127.0.0.1"));
    assert_eq!(body["admin_contact"], Value::Null);
    assert_eq!(body["min_client_version"], json!(1));
}

/// Всё, что задано в окружении, доходит до клиента как есть.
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
            ("DISPLAY_NAME", "Домашняя звонилка"),
            ("ADMIN_DISPLAY_NAME", "Фрум"),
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
            "display_name": "Домашняя звонилка",
            "admin_display_name": "Фрум",
            "admin_contact": "@frum_tg",
            "min_client_version": 3,
            // FCM в тестах не настроен: клиенту остаётся постоянное соединение.
            "fcm_supported": false,
        })
    );
}

// ------------------------------------------------- отладочная поверхность

/// По умолчанию отладочной страницы нет, а токен в query не принимается.
#[tokio::test]
async fn the_debug_surface_is_off_by_default() {
    let server = Server::start().await;

    let (status, _) = server.request("GET", "/", None, None).await;
    assert_eq!(status, 404, "отладочная страница не для боевого режима");

    // Токен настоящий — отказ именно из-за того, что он в query-строке,
    // а она целиком оседает в логах обратного прокси.
    let token = server.token("alice").await;
    let err = match server.connect_with_query(&token).await {
        Err(err) => err,
        Ok(_) => panic!("query-токен не должен пускать"),
    };
    assert!(err.contains("401"), "ожидался 401, получено: {err}");

    // Тот же токен в заголовке работает: закрыт канал, а не учётная запись.
    server
        .connect_with_header(&token)
        .await
        .expect("заголовок остаётся рабочим");

    // `/i` под флаг не попадает: по этой ссылке заводят учётные записи.
    let (status, _) = server.request("GET", "/i", None, None).await;
    assert_eq!(status, 200);
}

/// С флагом возвращается и то, и другое — иначе отлаживать нечем.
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
    // У страницы политика своя, мягче общей `default-src 'none'`: без
    // `unsafe-inline` её собственный скрипт не запустится.
    assert!(
        raw.to_lowercase()
            .contains("content-security-policy: default-src 'self'"),
        "у страницы должна быть своя политика: {raw:.400}"
    );

    let token = server.token("alice").await;
    server
        .connect_with_query(&token)
        .await
        .expect("под флагом query-токен работает");
}

/// Заголовки, которые не должны зависеть от настроек прокси.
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
            "нет заголовка {header}: {raw:.400}"
        );
    }
}

// ------------------------------------------------------------- лимит номера

/// Ответы «занят» и «принят» одинаково сообщают, есть ли у номера учётная
/// запись, поэтому перебор упирается в лимит — считаются все попытки.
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
    assert!(refused >= 2, "перебор номеров не был остановлен");

    // Лимит бьёт по перебору, а не по учётной записи: остальное работает.
    let (status, _) = server.request("GET", "/me", Some(&token), None).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn changing_a_password_invalidates_issued_tokens() {
    let server = Server::start().await;
    let token = server.token("carol").await;
    server.connect_with_token(&token).await; // пока рабочий

    let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
        .args(["user", "passwd", "carol", "--password", "yet-another-pass"])
        .env("USERS_DB", &server.users_db)
        .output()
        .expect("justcallctl runs");
    assert!(out.status.success());

    // Токен, выданный до смены пароля, больше не годится ни для сокета,
    // ни для продления сессии.
    let Err(err) = server.connect_with_header(&token).await else {
        panic!("старый токен не должен подключаться");
    };
    assert!(err.contains("401"), "{err}");

    let (status, body) = server
        .request("POST", "/auth/refresh", Some(&token), None)
        .await;
    assert_eq!(status, 401);
    assert_eq!(body["code"], json!("token_expired"));

    // По новому паролю вход есть.
    let (status, _) = server.login("carol", "yet-another-pass").await;
    assert_eq!(status, 200);
}

// ------------------------------------------------------------ справочник /users

#[tokio::test]
async fn directory_lists_mutual_contacts_only() {
    let server = Server::start().await;

    let (status, _) = server.request("GET", "/users", None, None).await;
    assert_eq!(status, 401, "справочник не для анонимов");

    // Обычному пользователю он доступен — в отличие от /admin/*.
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
        "себя в списке быть не должно"
    );
    assert_eq!(body["count"], json!(3));

    // Наружу уходит только то, что нужно для звонка.
    let bob = &body["users"][0];
    assert_eq!(bob["online"], json!(false));
    assert_eq!(
        bob["phone"],
        json!(seeded_phone("bob").as_str()),
        "номер — тот самый, что лежит в записной книжке звонящего"
    );
    assert!(
        bob.get("busy").is_none(),
        "занятость в справочнике не показывается вообще"
    );
    assert!(
        bob.get("role").is_none(),
        "роль абонента никого не касается"
    );
    assert!(bob.get("callId").is_none());
    assert!(!body.to_string().contains("$argon2"));
}

/// Главное правило: пока обе стороны не вписали номера друг друга, в списке
/// нет никого — и позвонить тоже нельзя.
#[tokio::test]
async fn a_one_sided_contact_shows_nothing() {
    let server = Server::start().await;
    let token = server.token("alice").await;

    // Начинаем с чистого листа: alice забывает всех, кого ей завели.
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
        "своих контактов не осталось: {body}"
    );

    // У bob номер alice по-прежнему записан — но ему это ничего не даёт.
    let (_, body) = server.get_as("/users", "bob").await;
    let names: Vec<&str> = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["userId"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["carol", "root"], "alice пропала и у него");

    // И звонок в одностороннем порядке не проходит: ответ ровно такой же,
    // как на звонок несуществующему абоненту.
    let mut bob = server.connect("bob").await;
    bob.expect("ready").await;
    bob.send(json!({"type":"invite","callId":call_id(),"to":"alice","sdp":"v=0 offer"}))
        .await;
    assert_eq!(bob.expect("error").await["code"], json!("user_offline"));

    // Взаимность возвращается — возвращается и связь.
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

/// Занятость не видна в справочнике: иначе две «занятые» строки рядом
/// выдавали бы, что эти двое разговаривают друг с другом.
#[tokio::test]
async fn the_directory_never_reveals_who_is_busy() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;

    let (_, body) = server.get_as("/users", "alice").await;
    let bob_row = |body: &Value| body["users"][0].clone();
    assert_eq!(bob_row(&body)["userId"], json!("bob"));
    assert_eq!(bob_row(&body)["online"], json!(true));

    // Идёт звонок — со стороны он никак не заметен.
    let id = invite(&mut alice, &mut bob, "bob").await;
    let (_, body) = server.get_as("/users", "carol").await;
    assert!(
        !body.to_string().contains("busy"),
        "ни поля, ни признака занятости: {body}"
    );
    for row in body["users"].as_array().unwrap() {
        assert_eq!(
            row["online"],
            json!(row["userId"] == json!("alice") || row["userId"] == json!("bob")),
            "видно только присутствие: {row}"
        );
    }

    // Узнать о занятости можно единственным способом — позвонив.
    let mut carol = server.connect("carol").await;
    carol.expect("ready").await;
    carol
        .send(json!({"type":"invite","callId":call_id(),"to":"bob","sdp":"v=0 offer"}))
        .await;
    assert_eq!(carol.expect("error").await["code"], json!("busy"));

    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    bob.expect("ended").await;

    // Отключившийся уходит в офлайн — присутствие показывать можно.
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

    // Звонок ещё жив, но в справочнике от этого видно только офлайн.
    let (_, body) = server.get_as("/users", "carol").await;
    let row = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["userId"] == json!("bob"))
        .expect("bob в справочнике")
        .clone();
    assert_eq!(row["online"], json!(false));

    // Дозвониться нельзя, и причина именно «офлайн»: при invite это
    // проверяется раньше занятости.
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
        "до заблокированного не дозвониться"
    );
}

#[tokio::test]
async fn a_call_placed_from_the_directory_goes_through() {
    let server = Server::start().await;
    let (mut alice, mut bob) = pair(&server).await;

    // Ровно то, что делает клиент: берёт имя из справочника и звонит по нему.
    let (_, body) = server.get_as("/users", "alice").await;
    let peer = body["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["online"] == json!(true))
        .expect("есть кому позвонить")["userId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(peer, "bob");

    let id = invite(&mut alice, &mut bob, &peer).await;
    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;
}

// ---------------------------------------------------- свой номер и контакты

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

    // Значимы только цифры: скобки и пробелы — оформление.
    let (status, body) = put(json!("+7 (900) 765-43-21")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["phone"], json!("79007654321"));

    // Проверки владения нет вовсе — но чужой номер занят.
    let (status, body) = put(json!(seeded_phone("bob").as_str())).await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], json!("phone_taken"));

    // Мусор отсекается разбором запроса.
    let (status, body) = put(json!("не номер")).await;
    assert_eq!(status, 400, "{body}");

    // Снятый номер убирает абонента отовсюду: его больше некому добавить.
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

    // Номер, за которым нет учётки, добавляется ровно так же, как настоящий:
    // иначе книжка стала бы способом проверять, кто здесь зарегистрирован.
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
    assert_eq!(body["changed"], json!(false), "повтор — не ошибка");

    let (status, body) = server
        .request("GET", "/me/contacts", Some(&token), None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        body["count"],
        json!(4),
        "трое заведённых плюс несуществующий"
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

    // Чужая книжка недоступна: ручка всегда про того, кто пришёл с токеном.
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

// ------------------------------------------------------------- push-токены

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

    // Повтор — не ошибка: FCM обновляет токен когда захочет, и клиент шлёт
    // его при каждом входе.
    let (status, _) = server
        .request(
            "POST",
            "/me/push-token",
            Some(&token),
            Some(json!({ "token": "device-alice-1", "platform": "android" })),
        )
        .await;
    assert_eq!(status, 204);

    // Платформа необязательна: другого клиента пока нет.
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

    // Снятие незнакомого токена — тоже успех: ручка идемпотентна, и «нет
    // такого» не должно рассказывать, за кем он числится.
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

    for bad in [json!(""), json!("   "), json!("с пробелом внутри")] {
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

    // Неизвестная платформа отсекается разбором запроса.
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
        assert_eq!(status, 401, "{method} без токена");
    }
}

/// Фоллбэк (§14): FCM на сервере не настроен, токенов ни у кого нет — звонок
/// офлайн-абоненту отвечает ровно тем же, чем отвечал до появления пушей.
#[tokio::test]
async fn without_fcm_an_offline_callee_is_still_user_offline() {
    let server = Server::start().await;
    let (_, info) = server.get_as("/server-info", "alice").await;
    assert_eq!(info["fcm_supported"], json!(false));

    let mut alice = server.connect("alice").await;
    alice.expect("ready").await;

    alice
        .send(json!({"type":"invite","callId":call_id(),"to":"bob","sdp":"v=0 offer"}))
        .await;

    let msg = alice.expect("error").await;
    assert_eq!(msg["code"], json!("user_offline"));
    assert_eq!(server.live_calls().await, 0, "звонок не заводится");
}

// -------------------------------------------------------------- админское API

#[tokio::test]
async fn admin_endpoints_require_the_admin_role() {
    let server = Server::start().await;

    for path in ["/admin/users", "/admin/calls"] {
        let (status, _) = server.request("GET", path, None, None).await;
        assert_eq!(status, 401, "{path} без токена");

        let (status, body) = server.get_as(path, "alice").await;
        assert_eq!(status, 403, "{path} обычным пользователем");
        assert_eq!(body["code"], json!("forbidden"));

        let (status, body) = server.get_as(path, "root").await;
        assert_eq!(status, 200, "{path} админом: {body}");
    }
}

#[tokio::test]
async fn admin_sees_the_live_call() {
    let server = Server::start().await;
    // Вход админа заранее: он стоит одного argon2, а звонок живёт RING_TIMEOUT.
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
    assert_eq!(call["talkMs"], Value::Null, "разговор ещё не начался");
    assert!(call["callerOnline"].as_bool().unwrap());
    assert!(call["startedAt"].as_u64().unwrap() > 0);

    bob.send(json!({"type":"accept","callId":id,"sdp":"v=0 answer"}))
        .await;
    alice.expect("accepted").await;
    bob.send(json!({"type":"connected","callId":id})).await;
    alice.expect_silence().await; // «connected» уже обработан

    let (_, body) = server.get_as("/admin/calls", "root").await;
    let call = &body["calls"][0];
    assert_eq!(call["status"], json!("active"));
    assert!(
        call["talkMs"].is_u64(),
        "у активного звонка есть длительность"
    );
    assert!(call["ageMs"].as_u64().unwrap() >= call["talkMs"].as_u64().unwrap());

    // Обрыв виден администратору до истечения grace-периода.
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
    // carol заведена, но не подключена — офлайн-пользователи тоже видны.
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

    // Хеши паролей наружу не отдаются ни при каких условиях.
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

    // Trickle ICE начинается до ответа.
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

    // Отмена до ответа — обеим сторонам cancelled.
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

    // Переход в Ringing не продлевает бюджет (RING_TIMEOUT_SECS=2 от создания).
    bob.send(json!({"type":"ringing","callId":id})).await;
    alice.expect("ringing").await;

    let started = std::time::Instant::now();
    assert_eq!(alice.expect("ended").await["reason"], json!("timeout"));
    assert_eq!(bob.expect("ended").await["reason"], json!("timeout"));
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(2500),
        "бюджет должен считаться от создания звонка, ждали {elapsed:?}"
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

    // §9.3: звонок занятому не трогает текущий звонок.
    carol
        .send(json!({"type":"invite","callId":call_id(),"to":"bob","sdp":"v=0"}))
        .await;
    assert_eq!(carol.expect("error").await["code"], json!("busy"));
    bob.expect_silence().await;

    // §9.7 сюда не относится: звонок жив.
    alice.send(json!({"type":"hangup","callId":id})).await;
    alice.expect("ended").await;
    bob.expect("ended").await;

    // §9.2: вызываемого нет в реестре.
    alice
        .send(json!({"type":"invite","callId":call_id(),"to":"dave","sdp":"v=0"}))
        .await;
    assert_eq!(alice.expect("error").await["code"], json!("user_offline"));

    // Звонок самому себе.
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

    // Повторный hangup игнорируется молча — ни ошибки, ни второго ended.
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

    // Соединение живо и полностью работоспособно.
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

    // Сервер жив.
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
    // Сообщения одного соединения обрабатываются по порядку: как только
    // кандидат дошёл до Alice, `connected` заведомо уже учтён.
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

    // Звонок не прерван, сигналинг работает через новое соединение.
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

    // Обрыв заметно короче RECONNECT_GRACE_SECS=2.
    drop(bob);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(server.live_calls().await, 1);

    let mut bob = server.connect("bob").await;
    let ready = bob.expect("ready").await;
    assert_eq!(ready["activeCall"]["callId"], json!(id));
    assert_eq!(ready["activeCall"]["status"], json!("active"));
    alice.expect_silence().await;

    // Опоздавший grace-таймер не должен убить восстановленный звонок.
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
        "запись о Bob не должна протечь"
    );
}

/// Последний пункт §16: записи в реестре не текут.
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
        "реестр не опустел: звонков {}, онлайн {}",
        server.live_calls().await,
        server.online_users().await
    );
}

/// `/healthz` открыт всему свету и потому не говорит ничего, кроме «жив».
///
/// Счётчик звонков на открытой ручке выдавал бы факт разговора: наблюдатель
/// поллит её и видит, когда в системе кто-то говорит. Ровно это знание
/// прячет правило видимости, убравшее занятость из справочника.
#[tokio::test]
async fn healthz_tells_nothing_but_ok() {
    let server = Server::start().await;
    assert_eq!(server.health().await, json!({"status":"ok"}));

    let (mut alice, mut bob) = pair(&server).await;
    let _id = invite(&mut alice, &mut bob, "bob").await;

    assert_eq!(
        server.health().await,
        json!({"status":"ok"}),
        "идёт звонок, а открытая ручка об этом молчит"
    );
}
