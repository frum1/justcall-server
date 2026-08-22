//! Server administration: users, live calls, presence.
//!
//! The split is deliberate:
//!
//! * `user …` and `invite …` work on the database **directly**, without the
//!   server. That means the first administrator can be created on an empty
//!   system, and writing to the store has no network surface at all. SQLite
//!   itself sorts out concurrent work with the server.
//! * `calls`, `online`, `status` ask a **running server**: live calls exist only
//!   in its memory and nowhere else.

use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use justcall::auth::UserId;
use justcall::config::{DEFAULT_DOMAIN, DEFAULT_USERS_DB, public_url_from};
use justcall::store::{self, Phone, Role, Store};
use serde::Deserialize;

#[derive(Parser)]
#[command(
    name = "justcallctl",
    version,
    about = "Administration of the justcall signalling server",
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Users: works on the store file, no server needed
    #[command(subcommand)]
    User(UserCommand),
    /// Invites: links a person creates an account with
    #[command(subcommand)]
    Invite(InviteCommand),
    /// Active calls on a running server
    Calls(Remote),
    /// Who is connected right now
    Online(Remote),
    /// Calls and presence on one screen
    Status(Remote),
}

#[derive(Subcommand)]
enum UserCommand {
    /// Create a user
    Add {
        login: String,
        /// The admin role: access to `calls`/`online`/`status`
        #[arg(long)]
        admin: bool,
        /// The password. Without the flag — a silent prompt with confirmation
        #[arg(long, env = "JUSTCALL_NEW_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        #[command(flatten)]
        store: StoreArg,
    },
    /// List the users
    List {
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Change a password
    Passwd {
        login: String,
        #[arg(long, env = "JUSTCALL_NEW_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Show, set or clear the number subscribers find each other by
    Phone {
        login: String,
        /// The new number. Without it — show the current one
        number: Option<String>,
        /// Clear the number: the subscriber vanishes from every directory
        #[arg(long, conflicts_with = "number")]
        clear: bool,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Change the role
    Role {
        login: String,
        #[arg(value_parser = ["user", "admin"])]
        role: String,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Disable: signing in is refused and existing tokens stop working
    Disable {
        login: String,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Re-enable
    Enable {
        login: String,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Delete a user
    Rm {
        login: String,
        #[command(flatten)]
        store: StoreArg,
    },
}

#[derive(Subcommand)]
enum InviteCommand {
    /// Issue an invite link
    Create {
        /// The lifetime: 48h, 30m, 7d or plain seconds
        #[arg(long, default_value = "48h")]
        ttl: String,
        /// The role of the future user
        #[arg(long, value_parser = ["user", "admin"], default_value = "user")]
        role: String,
        /// Who issues it — goes into the invite history
        #[arg(long, env = "JUSTCALL_ADMIN", default_value = "root")]
        by: String,
        /// The server domain — the link is built from it. Usually taken from
        /// `.env`, the same place the server reads it from
        #[arg(long, env = "DOMAIN", default_value = DEFAULT_DOMAIN)]
        domain: String,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Show the issued invites
    List {
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        store: StoreArg,
    },
    /// Revoke an invite by the identifier from `invite list`
    Revoke {
        id: String,
        #[command(flatten)]
        store: StoreArg,
    },
}

#[derive(Args)]
struct StoreArg {
    /// The user database
    #[arg(long, env = "USERS_DB", default_value = DEFAULT_USERS_DB)]
    users_db: String,
}

#[derive(Args)]
struct Remote {
    /// The server address
    #[arg(long, env = "JUSTCALL_URL", default_value = "http://127.0.0.1:8080")]
    url: String,
    /// The administrator's login
    #[arg(long, env = "JUSTCALL_ADMIN")]
    login: Option<String>,
    /// The administrator's password. Without the flag — a silent prompt
    #[arg(long, env = "JUSTCALL_PASSWORD", hide_env_values = true)]
    password: Option<String>,
    /// A ready JWT instead of a login/password pair
    #[arg(long, env = "JUSTCALL_TOKEN", hide_env_values = true)]
    token: Option<String>,
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    // So that `USERS_FILE` and `JUSTCALL_URL` are picked up from the same .env
    // the server uses.
    let _ = dotenvy::dotenv();

    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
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

// ------------------------------------------------------------------- users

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
            println!("created {user} ({})", role.as_str());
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
                println!("no users ({})", st.path().display());
                return Ok(());
            }
            println!(
                "{:<24} {:<7} {:<9} {:<16} CREATED (UTC)",
                "LOGIN", "ROLE", "STATUS", "PHONE"
            );
            for (id, record) in &users {
                println!(
                    "{:<24} {:<7} {:<9} {:<16} {}",
                    id,
                    record.role.as_str(),
                    if record.disabled {
                        "disabled"
                    } else {
                        "active"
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
            println!("password of {user} changed; previously issued tokens no longer work");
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
                        None => println!("{user}: no phone number set"),
                    }
                }
                (Some(raw), _) => {
                    // Ownership of a number is verified nowhere, here included —
                    // the administrator writes down whatever they were told.
                    let phone = Phone::new(&raw).map_err(|msg| format!("phone: {msg}"))?;
                    st.set_phone(&user, Some(&phone)).map_err(str_err)?;
                    println!("phone of {user}: {phone}");
                }
                (None, true) => {
                    st.set_phone(&user, None).map_err(str_err)?;
                    println!("phone of {user} cleared: nobody sees them any more");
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
            println!("{user} is now {}", role.as_str());
            Ok(())
        }

        UserCommand::Disable { login, store } => {
            let user = parse_login(&login)?;
            open(&store)?.set_disabled(&user, true).map_err(str_err)?;
            println!("{user} disabled");
            Ok(())
        }

        UserCommand::Enable { login, store } => {
            let user = parse_login(&login)?;
            open(&store)?.set_disabled(&user, false).map_err(str_err)?;
            println!("{user} enabled");
            Ok(())
        }

        UserCommand::Rm { login, store } => {
            let user = parse_login(&login)?;
            open(&store)?.remove(&user).map_err(str_err)?;
            println!("{user} deleted");
            Ok(())
        }
    }
}

fn open(arg: &StoreArg) -> Result<Store, String> {
    Store::open(&arg.users_db).map_err(str_err)
}

// ------------------------------------------------------------------ invites

fn invite(cmd: InviteCommand) -> Result<(), String> {
    match cmd {
        InviteCommand::Create {
            ttl,
            role,
            by,
            domain,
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

            // The token is in the fragment: a browser never sends it to the
            // server, so the link settles in neither proxy logs nor Referer.
            println!("{}/i#{token}", public_url_from(&domain));
            eprintln!(
                "valid for {}, role {}, the link cannot be shown again",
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
                println!("no invites");
                return Ok(());
            }
            println!(
                "{:<14} {:<14} {:<7} {:<10} EXPIRES / USED BY",
                "ID", "STATE", "ROLE", "ISSUED BY"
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
            println!("invite {} revoked", store::short_id(&revoked));
            Ok(())
        }
    }
}

/// `48h`, `30m`, `7d` or bare seconds.
fn parse_ttl(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    let (value, multiplier) = match raw.chars().last() {
        Some('s') => (&raw[..raw.len() - 1], 1),
        Some('m') => (&raw[..raw.len() - 1], 60),
        Some('h') => (&raw[..raw.len() - 1], 3600),
        Some('d') => (&raw[..raw.len() - 1], 86_400),
        _ => (raw, 1),
    };
    let value: u64 = value.parse().map_err(|_| {
        format!("cannot parse the lifetime {raw:?}: expected 48h, 30m, 7d or seconds")
    })?;
    if value == 0 {
        return Err("the lifetime has to be greater than zero".into());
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
    UserId::new(login).map_err(|msg| format!("the login {login:?} will not do: {msg}"))
}

fn ask_new_password() -> Result<String, String> {
    let first = rpassword::prompt_password("password: ").map_err(str_err)?;
    let again = rpassword::prompt_password("again: ").map_err(str_err)?;
    if first != again {
        return Err("the passwords do not match".into());
    }
    justcall::store::check_password(&first).map_err(str_err)?;
    Ok(first)
}

// ------------------------------------------------------------------ live state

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
        .map_err(|err| format!("cannot parse the {url} response: {err}"))
}

fn admin_token(remote: &Remote) -> Result<String, String> {
    if let Some(token) = &remote.token {
        return Ok(token.clone());
    }
    let login = remote
        .login
        .clone()
        .ok_or("an administrator --login is required (or --token)")?;
    let password = match &remote.password {
        Some(p) => p.clone(),
        None => rpassword::prompt_password(format!("password for {login}: ")).map_err(str_err)?,
    };

    let url = format!("{}/auth/login", remote.url.trim_end_matches('/'));
    let mut response = ureq::post(&url)
        .send_json(serde_json::json!({ "login": login, "password": password }))
        .map_err(|err| http_error(&url, err))?;
    let body: TokenResponse = response
        .body_mut()
        .read_json()
        .map_err(|err| format!("cannot parse the {url} response: {err}"))?;
    Ok(body.token)
}

/// The server message is more useful than "HTTP 401", so the error body is read.
fn http_error(url: &str, err: ureq::Error) -> String {
    match err {
        ureq::Error::StatusCode(code) => match code {
            401 => format!("{url}: wrong login or password (401)"),
            403 => format!("{url}: the admin role is required (403)"),
            429 => format!("{url}: too many sign-in attempts (429)"),
            other => format!("{url}: HTTP {other}"),
        },
        other => format!("{url}: {other}"),
    }
}

// --------------------------------------------------------------------- output

fn print_users(users: &UsersResponse) {
    println!("USERS: {} total, {} online", users.count, users.online);
    if users.users.is_empty() {
        return;
    }
    println!("{:<24} {:<7} {:<9} CALL", "LOGIN", "ROLE", "NET");
    for u in &users.users {
        println!(
            "{:<24} {:<7} {:<9} {}",
            u.user_id,
            u.role.as_deref().unwrap_or("—"),
            match (u.online, u.disabled) {
                (_, true) => "disabled",
                (true, _) => "online",
                (false, _) => "offline",
            },
            u.call_id.as_deref().unwrap_or("—")
        );
    }
}

fn print_calls(calls: &CallsResponse) {
    println!("CALLS: {}", calls.count);
    if calls.calls.is_empty() {
        return;
    }
    println!(
        "{:<38} {:<12} {:<12} {:<12} {:<9} TALK",
        "CALLID", "FROM", "TO", "STATUS", "TOTAL"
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
        println!("\n* — this participant is offline, RECONNECT_GRACE_SECS is running");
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

/// A date with no external dependencies: the Howard Hinnant algorithm, UTC.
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
