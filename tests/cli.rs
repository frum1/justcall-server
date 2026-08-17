//! `justcallctl`: команды над хранилищем пользователей. Сервер здесь не нужен —
//! именно этим свойством и пользуются при первичной настройке.

use std::path::PathBuf;
use std::process::{Command, Output};

use justcall::auth::UserId;
use justcall::store::{Credentials, Phone, Role, Store, Verdict};

const PASSWORD: &str = "test-password-1234";

struct Ctl {
    users_db: PathBuf,
}

impl Ctl {
    fn new(tag: &str) -> Ctl {
        let users_db = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{tag}.db"));
        for suffix in ["", "-wal", "-shm"] {
            let mut name = users_db.as_os_str().to_owned();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
        Ctl { users_db }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_justcallctl"))
            .args(args)
            .env("USERS_DB", &self.users_db)
            .env("JUSTCALL_NEW_PASSWORD", PASSWORD)
            .output()
            .expect("justcallctl runs")
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{args:?} упало: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn fails(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(!out.status.success(), "{args:?} должно было упасть");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn store(&self) -> Store {
        Store::open(&self.users_db).expect("store")
    }

    /// Байты базы целиком — чтобы убедиться, что секретов в ней нет.
    fn raw(&self) -> String {
        let mut all = Vec::new();
        for suffix in ["", "-wal"] {
            let mut name = self.users_db.as_os_str().to_owned();
            name.push(suffix);
            if let Ok(bytes) = std::fs::read(PathBuf::from(name)) {
                all.extend(bytes);
            }
        }
        String::from_utf8_lossy(&all).into_owned()
    }
}

impl Drop for Ctl {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = self.users_db.as_os_str().to_owned();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

fn uid(s: &str) -> UserId {
    UserId::new(s).unwrap()
}

#[test]
fn creates_the_first_admin_from_scratch() {
    let ctl = Ctl::new("bootstrap");
    // Файла нет вовсе — так выглядит установка с нуля.
    assert!(!ctl.users_db.exists());

    let out = ctl.ok(&["user", "add", "root", "--admin"]);
    assert!(out.contains("root"), "{out}");

    let store = ctl.store();
    let record = store.get(&uid("root")).unwrap().expect("root создан");
    assert_eq!(record.role, Role::Admin);
    assert!(!record.disabled);
    assert!(record.created_at > 0);

    // Пароль в базе только хешем.
    let raw = ctl.raw();
    assert!(!raw.contains(PASSWORD));
    assert!(raw.contains("$argon2"));
}

#[test]
fn rejects_a_duplicate_and_an_invalid_login() {
    let ctl = Ctl::new("validation");
    ctl.ok(&["user", "add", "alice"]);

    let err = ctl.fails(&["user", "add", "alice"]);
    assert!(err.contains("alice"), "{err}");

    let err = ctl.fails(&["user", "add", "Alice"]);
    assert!(err.contains("логин"), "{err}");

    let err = ctl.fails(&["user", "add", "ab"]);
    assert!(err.contains("3..=32"), "{err}");
}

#[test]
fn weak_password_is_refused() {
    let ctl = Ctl::new("weak");
    let out = Command::new(env!("CARGO_BIN_EXE_justcallctl"))
        .args(["user", "add", "alice", "--password", "short"])
        .env("USERS_DB", &ctl.users_db)
        .output()
        .expect("runs");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("8"),
        "должна быть названа минимальная длина"
    );
}

#[test]
fn lists_users_in_both_formats() {
    let ctl = Ctl::new("list");
    ctl.ok(&["user", "add", "alice"]);
    ctl.ok(&["user", "add", "root", "--admin"]);

    let table = ctl.ok(&["user", "list"]);
    assert!(table.contains("alice") && table.contains("root"), "{table}");
    assert!(table.contains("admin"), "{table}");
    assert!(!table.contains("$argon2"), "хеши в выводе не нужны");

    let json = ctl.ok(&["user", "list", "--json"]);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("валидный json");
    assert_eq!(parsed.as_array().unwrap().len(), 2);
    assert!(!json.contains("passwordHash"));
}

#[test]
fn a_number_can_be_shown_set_and_cleared() {
    let ctl = Ctl::new("phone");
    ctl.ok(&["user", "add", "alice"]);
    ctl.ok(&["user", "add", "bob"]);

    assert!(ctl.ok(&["user", "phone", "alice"]).contains("не задан"));

    // Значимы только цифры: оформление номера — дело вводящего.
    ctl.ok(&["user", "phone", "alice", "+7 (900) 123-45-67"]);
    assert_eq!(
        ctl.store().get(&uid("alice")).unwrap().unwrap().phone,
        Some(Phone::new("79001234567").unwrap())
    );
    assert!(ctl.ok(&["user", "phone", "alice"]).contains("79001234567"));
    assert!(ctl.ok(&["user", "list"]).contains("79001234567"));

    // Чужой номер занят, и своего у bob от этого не появляется.
    let err = ctl.fails(&["user", "phone", "bob", "79001234567"]);
    assert!(err.contains("another account"), "{err}");
    assert_eq!(ctl.store().get(&uid("bob")).unwrap().unwrap().phone, None);

    let err = ctl.fails(&["user", "phone", "bob", "не номер"]);
    assert!(err.contains("номер"), "{err}");

    ctl.ok(&["user", "phone", "alice", "--clear"]);
    assert_eq!(ctl.store().get(&uid("alice")).unwrap().unwrap().phone, None);
}

#[test]
fn empty_store_is_not_an_error() {
    let ctl = Ctl::new("empty");
    let out = ctl.ok(&["user", "list"]);
    assert!(out.contains("нет"), "{out}");
}

#[test]
fn password_change_invalidates_the_old_one() {
    let ctl = Ctl::new("passwd");
    ctl.ok(&["user", "add", "alice", "--password", PASSWORD]);
    let shared = ctl.store();
    assert_eq!(
        shared.verify(&uid("alice"), PASSWORD),
        Verdict::Ok(Credentials {
            role: Role::User,
            password_version: 1
        })
    );

    ctl.ok(&["user", "passwd", "alice", "--password", "another-password"]);

    assert_eq!(
        shared.verify(&uid("alice"), PASSWORD),
        Verdict::BadCredentials
    );
    // Версия пароля выросла — все выданные до смены токены недействительны.
    assert_eq!(
        shared.verify(&uid("alice"), "another-password"),
        Verdict::Ok(Credentials {
            role: Role::User,
            password_version: 2
        })
    );
}

#[test]
fn disable_enable_and_role_changes() {
    let ctl = Ctl::new("flags");
    ctl.ok(&["user", "add", "alice"]);

    ctl.ok(&["user", "disable", "alice"]);
    assert!(ctl.store().get(&uid("alice")).unwrap().unwrap().disabled);
    assert!(ctl.ok(&["user", "list"]).contains("блок"));

    ctl.ok(&["user", "enable", "alice"]);
    assert!(!ctl.store().get(&uid("alice")).unwrap().unwrap().disabled);

    ctl.ok(&["user", "role", "alice", "admin"]);
    assert_eq!(
        ctl.store().get(&uid("alice")).unwrap().unwrap().role,
        Role::Admin
    );
    // Роль вне словаря отвергает сам разбор аргументов.
    assert!(
        !ctl.run(&["user", "role", "alice", "superuser"])
            .status
            .success()
    );
}

#[test]
fn only_one_admin_may_exist_at_a_time() {
    let ctl = Ctl::new("single-admin");
    ctl.ok(&["user", "add", "root", "--admin"]);
    ctl.ok(&["user", "add", "alice"]);
    ctl.ok(&["user", "add", "bob"]);

    // Ни завести второго админа с ходу, ни повысить кого-то до него нельзя.
    let err = ctl.fails(&["user", "add", "carol", "--admin"]);
    assert!(err.contains("only one admin"), "{err}");
    assert!(ctl.store().get(&uid("carol")).unwrap().is_none());

    let err = ctl.fails(&["user", "role", "alice", "admin"]);
    assert!(err.contains("only one admin"), "{err}");
    assert_eq!(
        ctl.store().get(&uid("alice")).unwrap().unwrap().role,
        Role::User
    );

    // Приглашение с ролью admin — тоже отказ, до всякой регистрации.
    let err = ctl.fails(&["invite", "create", "--by", "root", "--role", "admin"]);
    assert!(err.contains("only one admin"), "{err}");

    // Переназначить ту же роль тому же человеку — не «второй админ», а
    // no-op, и это должно проходить.
    ctl.ok(&["user", "role", "root", "admin"]);

    // Освободилось место — освободилась и возможность.
    ctl.ok(&["user", "role", "root", "user"]);
    ctl.ok(&["user", "role", "bob", "admin"]);
    assert_eq!(
        ctl.store().get(&uid("bob")).unwrap().unwrap().role,
        Role::Admin
    );
}

#[test]
fn removes_a_user_and_complains_about_a_missing_one() {
    let ctl = Ctl::new("rm");
    ctl.ok(&["user", "add", "alice"]);
    ctl.ok(&["user", "rm", "alice"]);
    assert!(ctl.store().is_empty().unwrap());

    let err = ctl.fails(&["user", "rm", "alice"]);
    assert!(err.contains("alice"), "{err}");
}

// -------------------------------------------------------------- приглашения

#[test]
fn an_invite_link_carries_the_token_in_the_fragment() {
    let ctl = Ctl::new("invite-link");
    ctl.ok(&["user", "add", "root", "--admin"]);

    let out = ctl.ok(&[
        "invite",
        "create",
        "--by",
        "root",
        "--url",
        "https://call.example.com/",
        "--ttl",
        "12h",
    ]);
    let link = out.trim();
    assert!(link.starts_with("https://call.example.com/i#"), "{link}");

    // Токен — после решётки, и на сервер браузером не отправляется.
    let token = link.rsplit('#').next().unwrap();
    assert_eq!(token.len(), 43, "32 байта в base64url");

    // В базе только хеш: по ней ссылку не восстановить.
    assert!(!ctl.raw().contains(token));

    // И приглашение действительно рабочее.
    let invite = ctl.store().check_invite(token).expect("приглашение живо");
    assert_eq!(invite.role, Role::User);
    assert_eq!(invite.created_by, "root");
}

#[test]
fn invite_ttl_accepts_human_units() {
    let ctl = Ctl::new("invite-ttl");
    ctl.ok(&["user", "add", "root", "--admin"]);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (ttl, expected) in [("90s", 90), ("30m", 1800), ("2h", 7200), ("7d", 604_800)] {
        let link = ctl.ok(&["invite", "create", "--by", "root", "--ttl", ttl]);
        let token = link.trim().rsplit('#').next().unwrap().to_owned();
        let invite = ctl.store().check_invite(&token).unwrap();
        let actual = invite.expires_at - now;
        assert!(
            actual.abs_diff(expected) <= 2,
            "{ttl}: ожидалось ~{expected} с, получилось {actual}"
        );
    }

    assert!(
        ctl.fails(&["invite", "create", "--by", "root", "--ttl", "неделя"])
            .contains("срок")
    );
    assert!(
        ctl.fails(&["invite", "create", "--by", "root", "--ttl", "0h"])
            .contains("больше нуля")
    );
}

#[test]
fn invites_can_be_listed_and_revoked() {
    let ctl = Ctl::new("invite-list");
    // `--by` — это только атрибуция в истории, не существующая учётка, и
    // здесь нет ни одного пользователя: `--role admin` разрешён, пока
    // админа вообще ни у кого нет.
    let link = ctl.ok(&["invite", "create", "--by", "root", "--role", "admin"]);
    let token = link.trim().rsplit('#').next().unwrap().to_owned();

    let table = ctl.ok(&["invite", "list"]);
    assert!(table.contains("активно"), "{table}");
    assert!(table.contains("admin"), "{table}");
    assert!(
        !table.contains(&token),
        "сам токен в списке не показывается"
    );

    let rows: serde_json::Value =
        serde_json::from_str(&ctl.ok(&["invite", "list", "--json"])).expect("json");
    let id = rows[0]["id"].as_str().expect("id").to_owned();
    assert_eq!(id.len(), 12);

    ctl.ok(&["invite", "revoke", &id]);
    assert!(ctl.ok(&["invite", "list"]).contains("отозвано"));
    assert!(matches!(
        ctl.store().check_invite(&token),
        Err(justcall::errors::StoreError::InviteRevoked)
    ));

    let err = ctl.fails(&["invite", "revoke", "0000000000"]);
    assert!(err.contains("no such invite"), "{err}");
}

#[test]
fn an_empty_invite_list_is_not_an_error() {
    let ctl = Ctl::new("invite-empty");
    assert!(ctl.ok(&["invite", "list"]).contains("нет"));
}

#[test]
fn live_commands_need_a_reachable_server() {
    let ctl = Ctl::new("remote");
    // Порт заведомо никем не занят: важно, что ошибка внятная, а не паника.
    let out = ctl.run(&[
        "calls",
        "--url",
        "http://127.0.0.1:1",
        "--login",
        "root",
        "--password",
        PASSWORD,
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("ошибка"), "{err}");
    assert!(!err.contains(PASSWORD), "пароль не должен попадать в вывод");
}
