//! `justcallctl`: the commands over the user store. No server is needed here —
//! that property is exactly what the initial setup relies on.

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
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn fails(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(!out.status.success(), "{args:?} should have failed");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn store(&self) -> Store {
        Store::open(&self.users_db).expect("store")
    }

    /// The database bytes in full — to make sure no secrets are in there.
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
    // There is no file at all — that is what a fresh install looks like.
    assert!(!ctl.users_db.exists());

    let out = ctl.ok(&["user", "add", "root", "--admin"]);
    assert!(out.contains("root"), "{out}");

    let store = ctl.store();
    let record = store.get(&uid("root")).unwrap().expect("root was created");
    assert_eq!(record.role, Role::Admin);
    assert!(!record.disabled);
    assert!(record.created_at > 0);

    // The password is in the database as a hash only.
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
    assert!(err.contains("login"), "{err}");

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
        "the minimum length has to be named"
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
    assert!(
        !table.contains("$argon2"),
        "hashes have no place in the output"
    );

    let json = ctl.ok(&["user", "list", "--json"]);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(parsed.as_array().unwrap().len(), 2);
    assert!(!json.contains("passwordHash"));
}

#[test]
fn a_number_can_be_shown_set_and_cleared() {
    let ctl = Ctl::new("phone");
    ctl.ok(&["user", "add", "alice"]);
    ctl.ok(&["user", "add", "bob"]);

    assert!(
        ctl.ok(&["user", "phone", "alice"])
            .contains("no phone number")
    );

    // Only the digits matter: how a number is formatted is up to whoever types it.
    ctl.ok(&["user", "phone", "alice", "+7 (900) 123-45-67"]);
    assert_eq!(
        ctl.store().get(&uid("alice")).unwrap().unwrap().phone,
        Some(Phone::new("79001234567").unwrap())
    );
    assert!(ctl.ok(&["user", "phone", "alice"]).contains("79001234567"));
    assert!(ctl.ok(&["user", "list"]).contains("79001234567"));

    // Somebody else's number is taken, and bob gains none of his own from it.
    let err = ctl.fails(&["user", "phone", "bob", "79001234567"]);
    assert!(err.contains("another account"), "{err}");
    assert_eq!(ctl.store().get(&uid("bob")).unwrap().unwrap().phone, None);

    let err = ctl.fails(&["user", "phone", "bob", "not a number"]);
    assert!(err.contains("phone"), "{err}");

    ctl.ok(&["user", "phone", "alice", "--clear"]);
    assert_eq!(ctl.store().get(&uid("alice")).unwrap().unwrap().phone, None);
}

#[test]
fn empty_store_is_not_an_error() {
    let ctl = Ctl::new("empty");
    let out = ctl.ok(&["user", "list"]);
    assert!(out.contains("no users"), "{out}");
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
    // The password version grew — every token issued before the change is void.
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
    assert!(ctl.ok(&["user", "list"]).contains("disabled"));

    ctl.ok(&["user", "enable", "alice"]);
    assert!(!ctl.store().get(&uid("alice")).unwrap().unwrap().disabled);

    ctl.ok(&["user", "role", "alice", "admin"]);
    assert_eq!(
        ctl.store().get(&uid("alice")).unwrap().unwrap().role,
        Role::Admin
    );
    // A role outside the dictionary is rejected by argument parsing itself.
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

    // Neither creating a second admin outright nor promoting anyone is allowed.
    let err = ctl.fails(&["user", "add", "carol", "--admin"]);
    assert!(err.contains("only one admin"), "{err}");
    assert!(ctl.store().get(&uid("carol")).unwrap().is_none());

    let err = ctl.fails(&["user", "role", "alice", "admin"]);
    assert!(err.contains("only one admin"), "{err}");
    assert_eq!(
        ctl.store().get(&uid("alice")).unwrap().unwrap().role,
        Role::User
    );

    // An invite with the admin role is refused too, before any registration.
    let err = ctl.fails(&["invite", "create", "--by", "root", "--role", "admin"]);
    assert!(err.contains("only one admin"), "{err}");

    // Reassigning the same role to the same person is not a "second admin" but a
    // no-op, and it has to go through.
    ctl.ok(&["user", "role", "root", "admin"]);

    // The seat is free — and so is the possibility.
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

// -------------------------------------------------------------------- invites

#[test]
fn an_invite_link_carries_the_token_in_the_fragment() {
    let ctl = Ctl::new("invite-link");
    ctl.ok(&["user", "add", "root", "--admin"]);

    let out = ctl.ok(&[
        "invite",
        "create",
        "--by",
        "root",
        "--domain",
        "call.example.com",
        "--ttl",
        "12h",
    ]);
    let link = out.trim();
    assert!(link.starts_with("https://call.example.com/i#"), "{link}");

    // The token comes after the hash and is never sent to the server by a browser.
    let token = link.rsplit('#').next().unwrap();
    assert_eq!(token.len(), 43, "32 bytes in base64url");

    // The database holds only the hash: the link cannot be reconstructed from it.
    assert!(!ctl.raw().contains(token));

    // And the invite really does work.
    let invite = ctl
        .store()
        .check_invite(token)
        .expect("the invite is alive");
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
            "{ttl}: expected ~{expected} s, got {actual}"
        );
    }

    assert!(
        ctl.fails(&["invite", "create", "--by", "root", "--ttl", "a week"])
            .contains("lifetime")
    );
    assert!(
        ctl.fails(&["invite", "create", "--by", "root", "--ttl", "0h"])
            .contains("greater than zero")
    );
}

#[test]
fn invites_can_be_listed_and_revoked() {
    let ctl = Ctl::new("invite-list");
    // `--by` is attribution in the history only, not an existing account, and
    // there is not a single user here: `--role admin` is allowed while nobody
    // has an admin at all.
    let link = ctl.ok(&["invite", "create", "--by", "root", "--role", "admin"]);
    let token = link.trim().rsplit('#').next().unwrap().to_owned();

    let table = ctl.ok(&["invite", "list"]);
    assert!(table.contains("active"), "{table}");
    assert!(table.contains("admin"), "{table}");
    assert!(
        !table.contains(&token),
        "the token itself is not shown in the list"
    );

    let rows: serde_json::Value =
        serde_json::from_str(&ctl.ok(&["invite", "list", "--json"])).expect("json");
    let id = rows[0]["id"].as_str().expect("id").to_owned();
    assert_eq!(id.len(), 12);

    ctl.ok(&["invite", "revoke", &id]);
    assert!(ctl.ok(&["invite", "list"]).contains("revoked"));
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
    assert!(ctl.ok(&["invite", "list"]).contains("no invites"));
}

#[test]
fn live_commands_need_a_reachable_server() {
    let ctl = Ctl::new("remote");
    // The port is certainly free: what matters is a clear error, not a panic.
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
    assert!(err.contains("error"), "{err}");
    assert!(
        !err.contains(PASSWORD),
        "the password must not reach the output"
    );
}
