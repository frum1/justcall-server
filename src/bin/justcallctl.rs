//! Администрирование сервера: пользователи, живые звонки, присутствие.
//!
//! Разделение намеренное:
//!
//! * `user …` и `invite …` работают с базой **напрямую**, без сервера. Значит,
//!   первого администратора можно завести на пустой системе, а у записи в
//!   хранилище нет сетевой поверхности вообще. Одновременную работу с сервером
//!   разруливает сама SQLite.
//! * `calls`, `online`, `status` спрашивают **работающий сервер**: живые звонки
//!   существуют только в его памяти и больше нигде.

use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use justcall::auth::UserId;
use justcall::config::DEFAULT_USERS_DB;
use justcall::store::{self, Phone, Role, Store};
use serde::Deserialize;

#[derive(Parser)]
#[command(
    name = "justcallctl",
    version,
    about = "Администрирование сигналинг-сервера justcall",
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Пользователи: работа с файлом хранилища, сервер не нужен
    #[command(subcommand)]
    User(UserCommand),
    /// Приглашения: ссылки, по которым человек заводит себе учётную запись
    #[command(subcommand)]
    Invite(InviteCommand),
    /// Активные звонки на работающем сервере
    Calls(Remote),
    /// Кто сейчас подключён
    Online(Remote),
    /// Звонки и присутствие одним экраном
    Status(Remote),
}

#[derive(Subcommand)]
enum UserCommand {
    /// Завести пользователя
    Add {
        login: String,
        /// Роль admin: доступ к `calls`/`online`/`status`
        #[arg(long)]
        admin: bool,
        /// Пароль. Без флага — безэховый запрос с подтверждением
        #[arg(long, env = "JUSTCALL_NEW_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Список пользователей
    List {
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Сменить пароль
    Passwd {
        login: String,
        #[arg(long, env = "JUSTCALL_NEW_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Показать, задать или снять номер: по нему абоненты находят друг друга
    Phone {
        login: String,
        /// Новый номер. Без него — показать текущий
        number: Option<String>,
        /// Снять номер: абонент пропадёт из справочников
        #[arg(long, conflicts_with = "number")]
        clear: bool,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Сменить роль
    Role {
        login: String,
        #[arg(value_parser = ["user", "admin"])]
        role: String,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Заблокировать: вход запрещён, действующие токены перестают работать
    Disable {
        login: String,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Снять блокировку
    Enable {
        login: String,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Удалить пользователя
    Rm {
        login: String,
        #[command(flatten)]
        store: StoreArg,
    },
}

#[derive(Subcommand)]
enum InviteCommand {
    /// Выпустить ссылку-приглашение
    Create {
        /// Срок действия: 48h, 30m, 7d или просто секунды
        #[arg(long, default_value = "48h")]
        ttl: String,
        /// Роль будущего пользователя
        #[arg(long, value_parser = ["user", "admin"], default_value = "user")]
        role: String,
        /// Кто выпускает — попадёт в историю приглашения
        #[arg(long, env = "JUSTCALL_ADMIN", default_value = "root")]
        by: String,
        /// Внешний адрес сервера, из которого собирается ссылка
        #[arg(long, env = "PUBLIC_URL", default_value = "http://127.0.0.1:8080")]
        url: String,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Показать выпущенные приглашения
    List {
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Отозвать приглашение по идентификатору из `invite list`
    Revoke {
        id: String,
        #[command(flatten)]
        store: StoreArg,
    },
}

#[derive(Args)]
struct StoreArg {
    /// База данных пользователей
    #[arg(long, env = "USERS_DB", default_value = DEFAULT_USERS_DB)]
    users_db: String,
}

#[derive(Args)]
struct Remote {
    /// Адрес сервера
    #[arg(long, env = "JUSTCALL_URL", default_value = "http://127.0.0.1:8080")]
    url: String,
    /// Логин администратора
    #[arg(long, env = "JUSTCALL_ADMIN")]
    login: Option<String>,
    /// Пароль администратора. Без флага — безэховый запрос
    #[arg(long, env = "JUSTCALL_PASSWORD", hide_env_values = true)]
    password: Option<String>,
    /// Готовый JWT вместо пары логин/пароль
    #[arg(long, env = "JUSTCALL_TOKEN", hide_env_values = true)]
    token: Option<String>,
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    // Чтобы `USERS_FILE` и `JUSTCALL_URL` подхватывались из того же .env,
    // что и у сервера.
    let _ = dotenvy::dotenv();

    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ошибка: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::User(cmd) => user(cmd),
        Command::Invite(cmd) => invite(cmd),
        Command::Calls(remote) => {
            let calls = fetch::<CallsResponse>(&remote, "/admin/calls")?;
            if remote.json {
                print_json(&calls)
            } else {
                print_calls(&calls);
                Ok(())
            }
        }
        Command::Online(remote) => {
            let users = fetch::<UsersResponse>(&remote, "/admin/users")?;
            if remote.json {
                print_json(&users)
            } else {
                print_users(&users);
                Ok(())
            }
        }
        Command::Status(remote) => {
            let users = fetch::<UsersResponse>(&remote, "/admin/users")?;
            let calls = fetch::<CallsResponse>(&remote, "/admin/calls")?;
            if remote.json {
                return print_json(&serde_json::json!({ "users": users, "calls": calls }));
            }
            print_users(&users);
            println!();
            print_calls(&calls);
            Ok(())
        }
    }
}

// ------------------------------------------------------------- пользователи

fn user(cmd: UserCommand) -> Result<(), String> {
    match cmd {
        UserCommand::Add {
            login,
            admin,
            password,
            store,
        } => {
            let user = parse_login(&login)?;
            let password = match password {
                Some(p) => p,
                None => ask_new_password()?,
            };
            let role = if admin { Role::Admin } else { Role::User };
            open(&store)?
                .add(user.clone(), &password, role)
                .map_err(str_err)?;
            println!("создан {user} ({})", role.as_str());
            Ok(())
        }

        UserCommand::List { json, store } => {
            let st = open(&store)?;
            let users = st.list().map_err(str_err)?;
            if json {
                let rows: Vec<_> = users
                    .iter()
                    .map(|(id, r)| {
                        serde_json::json!({
                            "userId": id, "role": r.role, "phone": r.phone,
                            "createdAt": r.created_at, "disabled": r.disabled,
                        })
                    })
                    .collect();
                return print_json(&rows);
            }
            if users.is_empty() {
                println!("пользователей нет ({})", st.path().display());
                return Ok(());
            }
            println!(
                "{:<24} {:<7} {:<9} {:<16} СОЗДАН (UTC)",
                "ЛОГИН", "РОЛЬ", "СТАТУС", "НОМЕР"
            );
            for (id, record) in &users {
                println!(
                    "{:<24} {:<7} {:<9} {:<16} {}",
                    id,
                    record.role.as_str(),
                    if record.disabled {
                        "блок"
                    } else {
                        "активен"
                    },
                    match &record.phone {
                        Some(phone) => phone.as_str(),
                        None => "—",
                    },
                    fmt_unix(record.created_at)
                );
            }
            Ok(())
        }

        UserCommand::Passwd {
            login,
            password,
            store,
        } => {
            let user = parse_login(&login)?;
            let password = match password {
                Some(p) => p,
                None => ask_new_password()?,
            };
            open(&store)?
                .set_password(&user, &password)
                .map_err(str_err)?;
            println!("пароль {user} изменён; выданные ранее токены больше не действуют");
            Ok(())
        }

        UserCommand::Phone {
            login,
            number,
            clear,
            store,
        } => {
            let user = parse_login(&login)?;
            let st = open(&store)?;
            match (number, clear) {
                (None, false) => {
                    let record = st
                        .get(&user)
                        .map_err(str_err)?
                        .ok_or(format!("no such user: {user}"))?;
                    match record.phone {
                        Some(phone) => println!("{user}: {phone}"),
                        None => println!("{user}: номер не задан"),
                    }
                }
                (Some(raw), _) => {
                    // Владение номером не проверяется нигде: и здесь тоже —
                    // администратор вписывает то, что ему сказали.
                    let phone = Phone::new(&raw).map_err(|msg| format!("номер: {msg}"))?;
                    st.set_phone(&user, Some(&phone)).map_err(str_err)?;
                    println!("номер {user}: {phone}");
                }
                (None, true) => {
                    st.set_phone(&user, None).map_err(str_err)?;
                    println!("номер {user} снят: его больше никто не видит");
                }
            }
            Ok(())
        }

        UserCommand::Role { login, role, store } => {
            let user = parse_login(&login)?;
            let role = if role == "admin" {
                Role::Admin
            } else {
                Role::User
            };
            open(&store)?.set_role(&user, role).map_err(str_err)?;
            println!("{user} теперь {}", role.as_str());
            Ok(())
        }

        UserCommand::Disable { login, store } => {
            let user = parse_login(&login)?;
            open(&store)?.set_disabled(&user, true).map_err(str_err)?;
            println!("{user} заблокирован");
            Ok(())
        }

        UserCommand::Enable { login, store } => {
            let user = parse_login(&login)?;
            open(&store)?.set_disabled(&user, false).map_err(str_err)?;
            println!("{user} разблокирован");
            Ok(())
        }

        UserCommand::Rm { login, store } => {
            let user = parse_login(&login)?;
            open(&store)?.remove(&user).map_err(str_err)?;
            println!("{user} удалён");
            Ok(())
        }
    }
}

fn open(arg: &StoreArg) -> Result<Store, String> {
    Store::open(&arg.users_db).map_err(str_err)
}

// -------------------------------------------------------------- приглашения

fn invite(cmd: InviteCommand) -> Result<(), String> {
    match cmd {
        InviteCommand::Create {
            ttl,
            role,
            by,
            url,
            store,
        } => {
            let ttl_secs = parse_ttl(&ttl)?;
            let by = parse_login(&by)?;
            let role = if role == "admin" {
                Role::Admin
            } else {
                Role::User
            };

            let token = open(&store)?
                .create_invite(&by, role, ttl_secs)
                .map_err(str_err)?;

            // Токен в якоре: браузер не отправляет фрагмент серверу, поэтому
            // ссылка не осядет в логах прокси и в Referer.
            println!("{}/i#{token}", url.trim_end_matches('/'));
            eprintln!(
                "действует {}, роль {}, показать ссылку повторно нельзя",
                ttl,
                role.as_str()
            );
            Ok(())
        }

        InviteCommand::List { json, store } => {
            let invites = open(&store)?.invites().map_err(str_err)?;
            let now = now_unix();
            if json {
                let rows: Vec<_> = invites
                    .iter()
                    .map(|(id, inv)| {
                        serde_json::json!({
                            "id": store::short_id(id),
                            "state": inv.state(now).as_str(),
                            "role": inv.role,
                            "createdBy": inv.created_by,
                            "createdAt": inv.created_at,
                            "expiresAt": inv.expires_at,
                            "usedBy": inv.used_by,
                        })
                    })
                    .collect();
                return print_json(&rows);
            }
            if invites.is_empty() {
                println!("приглашений нет");
                return Ok(());
            }
            println!(
                "{:<14} {:<14} {:<7} {:<10} ИСТЕКАЕТ / КЕМ ИСПОЛЬЗОВАНО",
                "ID", "СОСТОЯНИЕ", "РОЛЬ", "ВЫПУСТИЛ"
            );
            for (id, inv) in &invites {
                let tail = match &inv.used_by {
                    Some(user) => user.clone(),
                    None => fmt_unix(inv.expires_at),
                };
                println!(
                    "{:<14} {:<14} {:<7} {:<10} {}",
                    store::short_id(id),
                    inv.state(now).as_str(),
                    inv.role.as_str(),
                    inv.created_by,
                    tail
                );
            }
            Ok(())
        }

        InviteCommand::Revoke { id, store } => {
            let revoked = open(&store)?.revoke_invite(&id).map_err(str_err)?;
            println!("приглашение {} отозвано", store::short_id(&revoked));
            Ok(())
        }
    }
}

/// `48h`, `30m`, `7d` или голые секунды.
fn parse_ttl(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    let (value, multiplier) = match raw.chars().last() {
        Some('s') => (&raw[..raw.len() - 1], 1),
        Some('m') => (&raw[..raw.len() - 1], 60),
        Some('h') => (&raw[..raw.len() - 1], 3600),
        Some('d') => (&raw[..raw.len() - 1], 86_400),
        _ => (raw, 1),
    };
    let value: u64 = value
        .parse()
        .map_err(|_| format!("не разобрать срок {raw:?}: ожидается 48h, 30m, 7d или секунды"))?;
    if value == 0 {
        return Err("срок действия должен быть больше нуля".into());
    }
    Ok(value * multiplier)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_login(login: &str) -> Result<UserId, String> {
    UserId::new(login).map_err(|msg| format!("логин {login:?} не годится: {msg}"))
}

fn ask_new_password() -> Result<String, String> {
    let first = rpassword::prompt_password("пароль: ").map_err(str_err)?;
    let again = rpassword::prompt_password("ещё раз: ").map_err(str_err)?;
    if first != again {
        return Err("пароли не совпадают".into());
    }
    justcall::store::check_password(&first).map_err(str_err)?;
    Ok(first)
}

// ------------------------------------------------------------ живое состояние

#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct UsersResponse {
    count: usize,
    online: usize,
    users: Vec<UserView>,
}

#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct UserView {
    user_id: String,
    role: Option<String>,
    created_at: Option<u64>,
    disabled: bool,
    online: bool,
    call_id: Option<String>,
}

#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CallsResponse {
    count: usize,
    calls: Vec<CallView>,
}

#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CallView {
    call_id: String,
    caller: String,
    callee: String,
    status: String,
    started_at: u64,
    age_ms: u64,
    talk_ms: Option<u64>,
    caller_online: bool,
    callee_online: bool,
}

#[derive(Deserialize)]
struct TokenResponse {
    token: String,
}

fn fetch<T: for<'de> Deserialize<'de>>(remote: &Remote, path: &str) -> Result<T, String> {
    let token = admin_token(remote)?;
    let url = format!("{}{path}", remote.url.trim_end_matches('/'));
    let mut response = ureq::get(&url)
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .map_err(|err| http_error(&url, err))?;
    response
        .body_mut()
        .read_json::<T>()
        .map_err(|err| format!("не разобрать ответ {url}: {err}"))
}

fn admin_token(remote: &Remote) -> Result<String, String> {
    if let Some(token) = &remote.token {
        return Ok(token.clone());
    }
    let login = remote
        .login
        .clone()
        .ok_or("нужен --login администратора (или --token)")?;
    let password = match &remote.password {
        Some(p) => p.clone(),
        None => rpassword::prompt_password(format!("пароль {login}: ")).map_err(str_err)?,
    };

    let url = format!("{}/auth/login", remote.url.trim_end_matches('/'));
    let mut response = ureq::post(&url)
        .send_json(serde_json::json!({ "login": login, "password": password }))
        .map_err(|err| http_error(&url, err))?;
    let body: TokenResponse = response
        .body_mut()
        .read_json()
        .map_err(|err| format!("не разобрать ответ {url}: {err}"))?;
    Ok(body.token)
}

/// Сообщение сервера полезнее, чем «HTTP 401», поэтому тело ошибки читается.
fn http_error(url: &str, err: ureq::Error) -> String {
    match err {
        ureq::Error::StatusCode(code) => match code {
            401 => format!("{url}: неверный логин или пароль (401)"),
            403 => format!("{url}: нужна роль admin (403)"),
            429 => format!("{url}: слишком много попыток входа (429)"),
            other => format!("{url}: HTTP {other}"),
        },
        other => format!("{url}: {other}"),
    }
}

// ---------------------------------------------------------------------- вывод

fn print_users(users: &UsersResponse) {
    println!(
        "ПОЛЬЗОВАТЕЛИ: {} всего, {} онлайн",
        users.count, users.online
    );
    if users.users.is_empty() {
        return;
    }
    println!("{:<24} {:<7} {:<9} ЗВОНОК", "ЛОГИН", "РОЛЬ", "СЕТЬ");
    for u in &users.users {
        println!(
            "{:<24} {:<7} {:<9} {}",
            u.user_id,
            u.role.as_deref().unwrap_or("—"),
            match (u.online, u.disabled) {
                (_, true) => "блок",
                (true, _) => "онлайн",
                (false, _) => "офлайн",
            },
            u.call_id.as_deref().unwrap_or("—")
        );
    }
}

fn print_calls(calls: &CallsResponse) {
    println!("ЗВОНКИ: {}", calls.count);
    if calls.calls.is_empty() {
        return;
    }
    println!(
        "{:<38} {:<12} {:<12} {:<12} {:<9} РАЗГОВОР",
        "CALLID", "ОТ", "КОМУ", "СТАТУС", "ВСЕГО"
    );
    for c in &calls.calls {
        let who = |name: &str, online: bool| {
            if online {
                name.to_owned()
            } else {
                format!("{name}*")
            }
        };
        println!(
            "{:<38} {:<12} {:<12} {:<12} {:<9} {}",
            c.call_id,
            who(&c.caller, c.caller_online),
            who(&c.callee, c.callee_online),
            c.status,
            fmt_ms(c.age_ms),
            c.talk_ms.map(fmt_ms).unwrap_or_else(|| "—".into()),
        );
    }
    if calls
        .calls
        .iter()
        .any(|c| !c.caller_online || !c.callee_online)
    {
        println!("\n* — участник сейчас офлайн, идёт отсчёт RECONNECT_GRACE_SECS");
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value).map_err(str_err)?;
    println!("{json}");
    Ok(())
}

fn fmt_ms(ms: u64) -> String {
    let secs = ms / 1000;
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

/// Дата без внешних зависимостей: алгоритм Хоуарда-Хиненанта, UTC.
fn fmt_unix(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let secs_of_day = ts % 86_400;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60
    )
}

fn str_err(err: impl std::fmt::Display) -> String {
    err.to_string()
}
