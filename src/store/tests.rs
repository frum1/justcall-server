use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

const PASSWORD: &str = "correct horse battery";

/// A unique path in the temporary directory: the tests run in parallel.
fn temp_path(tag: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "justcall-store-{}-{}-{tag}.db",
        std::process::id(),
        n
    ));
    path
}

/// Removes the database along with the WAL journals.
fn cleanup(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(name));
    }
}

fn uid(s: &str) -> UserId {
    UserId::new(s).expect("valid login")
}

/// The credentials of a freshly created user: password version 1.
fn fresh(role: Role) -> Credentials {
    Credentials {
        role,
        password_version: 1,
    }
}

/// alice (regular) and root (admin) in an in-memory database.
fn seeded() -> Store {
    let store = Store::in_memory().expect("in-memory store");
    store.add(uid("alice"), PASSWORD, Role::User).unwrap();
    store.add(uid("root"), PASSWORD, Role::Admin).unwrap();
    store
}

// ----------------------------------------------------------------- passwords

#[test]
fn hash_verifies_only_the_right_password() {
    let hash = hash_password(PASSWORD).unwrap();
    assert!(verify_password(&hash, PASSWORD));
    assert!(!verify_password(&hash, "correct horse batterx"));
    assert!(!verify_password(&hash, ""));
}

#[test]
fn hash_is_salted() {
    let a = hash_password(PASSWORD).unwrap();
    let b = hash_password(PASSWORD).unwrap();
    assert_ne!(a, b, "identical passwords must produce different hashes");
}

#[test]
fn plaintext_never_appears_in_the_hash() {
    let hash = hash_password("swordfish-swordfish").unwrap();
    assert!(!hash.contains("swordfish"));
    assert!(hash.starts_with("$argon2"));
}

#[test]
fn password_policy() {
    assert!(check_password("1234567").is_err(), "too short");
    assert!(check_password("12345678").is_ok());
    assert!(
        check_password(&"x".repeat(MAX_PASSWORD_LEN + 1)).is_err(),
        "too long"
    );
    assert!(matches!(
        hash_password("short"),
        Err(StoreError::WeakPassword { .. })
    ));
}

#[test]
fn broken_hash_does_not_panic() {
    assert!(!verify_password("not a hash at all", PASSWORD));
}

// ----------------------------------------------------------------- users

#[test]
fn add_list_and_remove() {
    let store = seeded();

    assert_eq!(store.count().unwrap(), 2);
    assert_eq!(store.get(&uid("root")).unwrap().unwrap().role, Role::Admin);
    assert!(matches!(
        store.add(uid("alice"), PASSWORD, Role::User),
        Err(StoreError::AlreadyExists { .. })
    ));

    // The list is sorted by login: both the directory and the CLI rely on it.
    let logins: Vec<String> = store
        .list()
        .unwrap()
        .iter()
        .map(|(id, _)| id.to_string())
        .collect();
    assert_eq!(logins, vec!["alice", "root"]);

    store.remove(&uid("alice")).unwrap();
    assert!(matches!(
        store.remove(&uid("alice")),
        Err(StoreError::NoSuchUser { .. })
    ));
    assert_eq!(store.count().unwrap(), 1);
    assert!(store.get(&uid("alice")).unwrap().is_none());
}

/// There is exactly one, and they are in charge: a second `add` with `--admin`
/// fails while the first is in place, and succeeds as usual once they are gone.
#[test]
fn only_one_admin_is_allowed() {
    let store = seeded(); // alice: user, root: admin

    assert!(matches!(
        store.add(uid("carol"), PASSWORD, Role::Admin),
        Err(StoreError::AdminAlreadyExists)
    ));
    assert!(
        store.get(&uid("carol")).unwrap().is_none(),
        "was not created"
    );

    assert!(matches!(
        store.set_role(&uid("alice"), Role::Admin),
        Err(StoreError::AdminAlreadyExists)
    ));
    assert_eq!(store.get(&uid("alice")).unwrap().unwrap().role, Role::User);

    // Reassigning the same role to the same person is not a second admin.
    store.set_role(&uid("root"), Role::Admin).unwrap();

    // A demotion frees the seat for somebody else.
    store.set_role(&uid("root"), Role::User).unwrap();
    store.set_role(&uid("alice"), Role::Admin).unwrap();
    assert_eq!(store.get(&uid("alice")).unwrap().unwrap().role, Role::Admin);
}

#[test]
fn changes_to_a_missing_user_are_refused() {
    let store = seeded();
    let ghost = uid("nobody");
    assert!(matches!(
        store.set_password(&ghost, "another-password"),
        Err(StoreError::NoSuchUser { .. })
    ));
    assert!(matches!(
        store.set_role(&ghost, Role::Admin),
        Err(StoreError::NoSuchUser { .. })
    ));
    assert!(matches!(
        store.set_disabled(&ghost, true),
        Err(StoreError::NoSuchUser { .. })
    ));
}

#[test]
fn survives_a_round_trip_through_the_file() {
    let path = temp_path("roundtrip");
    {
        let store = Store::open(&path).unwrap();
        store.add(uid("alice"), PASSWORD, Role::User).unwrap();
        store.add(uid("root"), PASSWORD, Role::Admin).unwrap();
        store.set_disabled(&uid("alice"), true).unwrap();
    }

    let reopened = Store::open(&path).unwrap();
    let alice = reopened
        .get(&uid("alice"))
        .unwrap()
        .expect("alice survived");
    assert!(alice.disabled);
    assert_eq!(alice.role, Role::User);
    assert!(alice.created_at > 0);
    assert_eq!(alice.password_version, 1);
    assert!(verify_password(&alice.password_hash, PASSWORD));
    assert_eq!(
        reopened.get(&uid("root")).unwrap().unwrap().role,
        Role::Admin
    );

    cleanup(&path);
}

#[test]
fn a_new_database_is_private() {
    let path = temp_path("perms");
    let _store = Store::open(&path).unwrap();
    assert!(path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode {:o}", mode & 0o777);
    }

    cleanup(&path);
}

#[test]
fn a_database_from_the_future_is_refused() {
    let path = temp_path("version");
    {
        let store = Store::open(&path).unwrap();
        let conn = store.lock();
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
    }
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::Version { .. })
    ));
    cleanup(&path);
}

#[test]
fn verifying_credentials() {
    let store = seeded();

    assert_eq!(
        store.verify(&uid("alice"), PASSWORD),
        Verdict::Ok(fresh(Role::User))
    );
    assert_eq!(
        store.verify(&uid("root"), PASSWORD),
        Verdict::Ok(fresh(Role::Admin))
    );
    assert_eq!(
        store.verify(&uid("alice"), "wrong"),
        Verdict::BadCredentials
    );
    assert_eq!(
        store.verify(&uid("nobody"), PASSWORD),
        Verdict::BadCredentials,
        "a non-existent login is indistinguishable from a wrong password"
    );
}

#[test]
fn disabled_user_is_rejected_but_only_with_the_right_password() {
    let store = seeded();
    store.set_disabled(&uid("alice"), true).unwrap();

    assert_eq!(store.verify(&uid("alice"), PASSWORD), Verdict::Disabled);
    // Otherwise the answer reveals that the account exists.
    assert_eq!(
        store.verify(&uid("alice"), "wrong"),
        Verdict::BadCredentials
    );
}

#[test]
fn changing_a_password_bumps_the_version() {
    let store = seeded();
    assert_eq!(
        store.get(&uid("alice")).unwrap().unwrap().password_version,
        1,
        "the version is set at creation"
    );

    // A counter, not a timestamp: a password change must bump the version even in
    // the same second the token was issued.
    store
        .set_password(&uid("alice"), "another-password")
        .unwrap();
    assert_eq!(
        store.get(&uid("alice")).unwrap().unwrap().password_version,
        2
    );
    store
        .set_password(&uid("alice"), "third-password-1")
        .unwrap();
    assert_eq!(
        store.get(&uid("alice")).unwrap().unwrap().password_version,
        3
    );
    assert_eq!(
        store.verify(&uid("alice"), PASSWORD),
        Verdict::BadCredentials
    );
}

// -------------------------------------------------------- numbers and contacts

fn phone(raw: &str) -> Phone {
    Phone::new(raw).expect("valid phone")
}

/// Two people who wrote each other's numbers down — the minimal working setup.
fn acquainted() -> Store {
    let store = seeded();
    store.add(uid("bob"), PASSWORD, Role::User).unwrap();
    store
        .set_phone(&uid("alice"), Some(&phone("+7 900 111")))
        .unwrap();
    store
        .set_phone(&uid("bob"), Some(&phone("+7 900 222")))
        .unwrap();
    store
        .add_contact(&uid("alice"), &phone("+7 900 222"))
        .unwrap();
    store
        .add_contact(&uid("bob"), &phone("+7 900 111"))
        .unwrap();
    store
}

#[test]
fn a_phone_number_is_only_its_digits() {
    assert_eq!(phone("+7 (900) 123-45-67").as_str(), "79001234567");
    assert_eq!(phone("79001234567"), phone("+7 900 123 45 67"));
    // Letters mean the person typed something that is not a number: not to be dropped.
    assert!(Phone::new("+7 900 ALO-CALL").is_err());
    assert!(Phone::new("1234").is_err(), "too short");
    assert!(Phone::new(&"9".repeat(21)).is_err(), "too long");
}

#[test]
fn a_number_belongs_to_one_account() {
    let store = seeded();
    store
        .set_phone(&uid("alice"), Some(&phone("79001234567")))
        .unwrap();
    assert!(matches!(
        store.set_phone(&uid("root"), Some(&phone("+7 900 123-45-67"))),
        Err(StoreError::PhoneTaken)
    ));

    // A freed number can be taken again.
    store.set_phone(&uid("alice"), None).unwrap();
    store
        .set_phone(&uid("root"), Some(&phone("79001234567")))
        .unwrap();
    assert_eq!(
        store.get(&uid("root")).unwrap().unwrap().phone,
        Some(phone("79001234567"))
    );
}

#[test]
fn contacts_are_a_set_of_numbers() {
    let store = seeded();
    assert!(
        store
            .add_contact(&uid("alice"), &phone("79001112233"))
            .unwrap()
    );
    assert!(
        !store
            .add_contact(&uid("alice"), &phone("+7 900 111 22 33"))
            .unwrap(),
        "the same number in another form is not a new contact"
    );
    assert_eq!(
        store.contacts(&uid("alice")).unwrap(),
        vec![phone("79001112233")]
    );

    assert!(
        store
            .remove_contact(&uid("alice"), &phone("79001112233"))
            .unwrap()
    );
    assert!(
        !store
            .remove_contact(&uid("alice"), &phone("79001112233"))
            .unwrap()
    );
    assert!(store.contacts(&uid("alice")).unwrap().is_empty());

    assert!(matches!(
        store.add_contact(&uid("nobody-here"), &phone("79001112233")),
        Err(StoreError::NoSuchUser { .. })
    ));
}

/// The main rule: visibility is mutual. A one-way contact grants nothing.
#[test]
fn the_directory_holds_only_mutual_contacts() {
    let store = acquainted();
    let (alice, bob, root) = (uid("alice"), uid("bob"), uid("root"));

    assert_eq!(
        store.mutual(&alice).unwrap(),
        vec![(bob.clone(), phone("7900222"))]
    );
    assert!(store.sees(&alice, &bob).unwrap());
    assert!(store.sees(&bob, &alice).unwrap());

    // root added both, but nobody has his number — so nobody sees him.
    store.set_phone(&root, Some(&phone("7900333"))).unwrap();
    store.add_contact(&root, &phone("7900111")).unwrap();
    store.add_contact(&root, &phone("7900222")).unwrap();
    assert!(
        store.mutual(&root).unwrap().is_empty(),
        "the link is one-way"
    );
    assert!(!store.sees(&root, &alice).unwrap());
    assert!(!store.sees(&alice, &root).unwrap());

    // As soon as alice reciprocates, the two see each other.
    store.add_contact(&alice, &phone("7900333")).unwrap();
    assert!(store.sees(&root, &alice).unwrap());
    assert!(store.sees(&alice, &root).unwrap());
}

#[test]
fn without_a_number_of_your_own_you_see_nobody_and_nobody_sees_you() {
    let store = acquainted();
    store.set_phone(&uid("alice"), None).unwrap();

    assert!(store.mutual(&uid("alice")).unwrap().is_empty());
    assert!(store.mutual(&uid("bob")).unwrap().is_empty());
    assert!(!store.sees(&uid("alice"), &uid("bob")).unwrap());
    assert!(!store.sees(&uid("bob"), &uid("alice")).unwrap());
}

#[test]
fn a_blocked_user_drops_out_of_the_directory() {
    let store = acquainted();
    store.set_disabled(&uid("bob"), true).unwrap();

    assert!(store.mutual(&uid("alice")).unwrap().is_empty());
    assert!(!store.sees(&uid("alice"), &uid("bob")).unwrap());
}

#[test]
fn deleting_a_user_takes_the_contact_list_with_it() {
    let store = acquainted();
    store.remove(&uid("alice")).unwrap();

    assert!(store.contacts(&uid("alice")).unwrap().is_empty());
    // A deleted user's number stays in the other book: it is just a number.
    assert_eq!(store.contacts(&uid("bob")).unwrap(), vec![phone("7900111")]);
}

#[test]
fn a_contact_list_has_a_ceiling() {
    let store = seeded();
    for n in 0..MAX_CONTACTS {
        store
            .add_contact(&uid("alice"), &phone(&format!("7900{n:07}")))
            .unwrap();
    }
    assert!(matches!(
        store.add_contact(&uid("alice"), &phone("79009999999")),
        Err(StoreError::TooManyContacts { .. })
    ));
}

// --------------------------------------------------------------- push tokens

#[test]
fn a_push_token_is_bound_to_the_account() {
    let store = seeded();
    assert!(!store.has_push_tokens(&uid("alice")).unwrap());

    store
        .set_push_token(&uid("alice"), "device-a", Platform::Android)
        .unwrap();
    store
        .set_push_token(&uid("alice"), "device-b", Platform::Ios)
        .unwrap();

    assert!(store.has_push_tokens(&uid("alice")).unwrap());
    let mut tokens = store.push_tokens(&uid("alice")).unwrap();
    tokens.sort();
    assert_eq!(tokens, vec!["device-a", "device-b"]);
    assert!(store.push_tokens(&uid("root")).unwrap().is_empty());
}

#[test]
fn registering_a_token_again_moves_it_instead_of_cloning_it() {
    let store = seeded();
    store
        .set_push_token(&uid("alice"), "device-a", Platform::Android)
        .unwrap();
    // The same phone, signed in under another account.
    store
        .set_push_token(&uid("root"), "device-a", Platform::Android)
        .unwrap();

    assert!(
        store.push_tokens(&uid("alice")).unwrap().is_empty(),
        "the wake-up must not go to the phone's previous owner"
    );
    assert_eq!(store.push_tokens(&uid("root")).unwrap(), vec!["device-a"]);
}

#[test]
fn only_the_owner_can_take_a_token_off() {
    let store = seeded();
    store
        .set_push_token(&uid("alice"), "device-a", Platform::Android)
        .unwrap();

    assert!(
        !store.delete_push_token(&uid("root"), "device-a").unwrap(),
        "somebody else's token is not removed by knowing it alone"
    );
    assert!(store.has_push_tokens(&uid("alice")).unwrap());

    assert!(store.delete_push_token(&uid("alice"), "device-a").unwrap());
    assert!(!store.has_push_tokens(&uid("alice")).unwrap());
    // Removing it twice is not an error: the endpoint is idempotent.
    assert!(!store.delete_push_token(&uid("alice"), "device-a").unwrap());
}

#[test]
fn an_unregistered_token_is_forgotten_without_asking_whose_it_is() {
    let store = seeded();
    store
        .set_push_token(&uid("alice"), "device-a", Platform::Android)
        .unwrap();

    assert!(store.forget_push_token("device-a").unwrap());
    assert!(!store.forget_push_token("device-a").unwrap());
    assert!(!store.has_push_tokens(&uid("alice")).unwrap());
}

#[test]
fn the_oldest_devices_fall_off_the_list() {
    let store = seeded();
    for n in 0..MAX_PUSH_TOKENS + 3 {
        store
            .set_push_token(&uid("alice"), &format!("device-{n:02}"), Platform::Android)
            .unwrap();
    }

    let tokens = store.push_tokens(&uid("alice")).unwrap();
    assert_eq!(tokens.len(), MAX_PUSH_TOKENS);
    // The oldest are evicted: the first three registrations.
    assert!(!tokens.contains(&"device-00".to_string()));
    assert!(tokens.contains(&"device-12".to_string()));
}

#[test]
fn a_token_cannot_outlive_its_account() {
    let store = seeded();
    store
        .set_push_token(&uid("alice"), "device-a", Platform::Android)
        .unwrap();
    store.remove(&uid("alice")).unwrap();

    assert!(!store.has_push_tokens(&uid("alice")).unwrap());
    assert!(!store.forget_push_token("device-a").unwrap());
}

#[test]
fn a_token_of_a_missing_user_is_refused() {
    let store = seeded();
    assert!(matches!(
        store.set_push_token(&uid("nobody"), "device-a", Platform::Android),
        Err(StoreError::NoSuchUser { .. })
    ));
}

// ------------------------------------------------------- server-side secrets

#[test]
fn a_generated_secret_outlives_the_process() {
    let path = temp_path("secret");
    let first = {
        let store = Store::open(&path).unwrap();
        store
            .secret_or_create(JWT_SECRET_KEY, || "made-up".into())
            .unwrap()
    };
    assert_eq!(first, "made-up", "nothing stored yet, so ours is taken");

    // Reopening is what a restart looks like from here: the stored value wins and
    // the freshly generated one is thrown away. Were it otherwise, every restart
    // would sign every user out.
    let store = Store::open(&path).unwrap();
    let second = store
        .secret_or_create(JWT_SECRET_KEY, || "a different one".into())
        .unwrap();
    assert_eq!(second, first);

    // Keys do not bleed into each other.
    let other = store
        .secret_or_create("something_else", || "other".into())
        .unwrap();
    assert_eq!(other, "other");
    assert_eq!(
        store
            .secret_or_create(JWT_SECRET_KEY, || "nope".into())
            .unwrap(),
        first
    );

    cleanup(&path);
}

/// A table added to `SCHEMA` by a later build has to reach a database that
/// already carries the current version, so the schema is applied on **every**
/// open and not only when the version moves. Gated behind the version bump, such
/// a table is never created at all and the first query against it fails at
/// start-up — which is exactly how the server refused to come up once.
#[test]
fn the_schema_is_reapplied_on_every_open() {
    let path = temp_path("reschema");
    {
        let store = Store::open(&path).unwrap();
        store
            .lock()
            .execute_batch("DROP TABLE server_secrets")
            .unwrap();
    }

    let store = Store::open(&path).unwrap();
    assert_eq!(
        store
            .secret_or_create(JWT_SECRET_KEY, || "back again".into())
            .unwrap(),
        "back again",
        "the missing table has to be recreated on open"
    );

    cleanup(&path);
}

// -------------------------------------------------------------------- invites

#[test]
fn invite_is_stored_only_as_a_hash() {
    let path = temp_path("invite-hash");
    let token = {
        let store = Store::open(&path).unwrap();
        store.add(uid("root"), PASSWORD, Role::Admin).unwrap();
        store.create_invite(&uid("root"), Role::User, 3600).unwrap()
    };

    // We look for the token in every database file, the WAL journal included.
    for suffix in ["", "-wal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        if let Ok(raw) = std::fs::read(PathBuf::from(name)) {
            assert!(
                !String::from_utf8_lossy(&raw).contains(&token),
                "the token itself must never reach the disk ({suffix})"
            );
        }
    }
    // 32 bytes of base64url without padding — like the rest of our secrets.
    assert_eq!(token.len(), 43);

    cleanup(&path);
}

#[test]
fn redeeming_creates_the_user_and_burns_the_invite() {
    let store = seeded();
    let token = store.create_invite(&uid("root"), Role::User, 3600).unwrap();

    let created_with = store
        .redeem_invite(&token, uid("ivanov"), "new-password-1")
        .unwrap();
    assert_eq!(created_with, fresh(Role::User));

    let created = store.get(&uid("ivanov")).unwrap().expect("created");
    assert!(verify_password(&created.password_hash, "new-password-1"));
    assert_eq!(created.role, Role::User);
    assert!(!created.disabled);

    let (_, invite) = store.invites().unwrap().pop().unwrap();
    assert_eq!(invite.state(now_unix()), InviteState::Used);
    assert_eq!(invite.used_by.as_deref(), Some("ivanov"));
    assert_eq!(invite.created_by, "root");

    // The second time is a refusal, and no second user appears.
    assert!(matches!(
        store.redeem_invite(&token, uid("petrov"), "new-password-1"),
        Err(StoreError::InviteUsed)
    ));
    assert!(store.get(&uid("petrov")).unwrap().is_none());
}

#[test]
fn invite_role_is_inherited_by_the_new_user() {
    let store = seeded();
    // Room for an admin invite: the only admin gives the role up.
    store.set_role(&uid("root"), Role::User).unwrap();
    let token = store
        .create_invite(&uid("root"), Role::Admin, 3600)
        .unwrap();
    let credentials = store
        .redeem_invite(&token, uid("newadmin"), "new-password-1")
        .unwrap();
    assert_eq!(credentials.role, Role::Admin);
    assert_eq!(
        store.get(&uid("newadmin")).unwrap().unwrap().role,
        Role::Admin
    );
}

#[test]
fn expired_and_revoked_invites_are_refused() {
    let store = seeded();

    // TTL 0 — the invite expired the moment it was issued.
    let expired = store.create_invite(&uid("root"), Role::User, 0).unwrap();
    assert!(matches!(
        store.redeem_invite(&expired, uid("ivanov"), "new-password-1"),
        Err(StoreError::InviteExpired)
    ));

    let live = store.create_invite(&uid("root"), Role::User, 3600).unwrap();
    let id = store.revoke_invite(short_id(&invite_id(&live))).unwrap();
    assert_eq!(id, invite_id(&live));
    assert!(matches!(
        store.redeem_invite(&live, uid("ivanov"), "new-password-1"),
        Err(StoreError::InviteRevoked)
    ));

    assert!(
        store.get(&uid("ivanov")).unwrap().is_none(),
        "nobody was created"
    );
}

#[test]
fn unknown_invite_is_refused_without_touching_the_store() {
    let store = seeded();
    assert!(matches!(
        store.redeem_invite("never issued", uid("ivanov"), "new-password-1"),
        Err(StoreError::NoSuchInvite { .. })
    ));
    assert_eq!(store.count().unwrap(), 2);
}

#[test]
fn a_taken_login_leaves_the_invite_usable() {
    let store = seeded();
    let token = store.create_invite(&uid("root"), Role::User, 3600).unwrap();

    assert!(matches!(
        store.redeem_invite(&token, uid("alice"), "new-password-1"),
        Err(StoreError::AlreadyExists { .. })
    ));
    // A taken login is a user error, not a reason to burn the invite.
    assert_eq!(
        store.check_invite(&token).unwrap().state(now_unix()),
        InviteState::Active
    );

    store
        .redeem_invite(&token, uid("ivanov"), "new-password-1")
        .unwrap();
}

#[test]
fn a_weak_password_leaves_the_invite_usable() {
    let store = seeded();
    let token = store.create_invite(&uid("root"), Role::User, 3600).unwrap();

    assert!(matches!(
        store.redeem_invite(&token, uid("ivanov"), "short"),
        Err(StoreError::WeakPassword { .. })
    ));
    assert!(store.get(&uid("ivanov")).unwrap().is_none());
    assert!(store.check_invite(&token).is_ok());
}

#[test]
fn revoking_by_an_ambiguous_prefix_is_refused() {
    let store = seeded();
    store.create_invite(&uid("root"), Role::User, 3600).unwrap();
    store.create_invite(&uid("root"), Role::User, 3600).unwrap();

    assert!(matches!(
        store.revoke_invite(""),
        Err(StoreError::AmbiguousInvite { .. })
    ));
    assert!(matches!(
        store.revoke_invite("no such thing"),
        Err(StoreError::NoSuchInvite { .. })
    ));
}

#[test]
fn checking_an_invite_does_not_burn_it() {
    let store = seeded();
    let token = store.create_invite(&uid("root"), Role::User, 3600).unwrap();

    assert_eq!(store.check_invite(&token).unwrap().role, Role::User);
    assert!(
        store.check_invite(&token).is_ok(),
        "checking redeems nothing"
    );

    store
        .redeem_invite(&token, uid("ivanov"), "new-password-1")
        .unwrap();
    assert!(matches!(
        store.check_invite(&token),
        Err(StoreError::InviteUsed)
    ));
}

#[test]
fn stale_invites_are_swept_when_new_ones_are_issued() {
    let store = seeded();
    let ancient = now_unix() - INVITE_HISTORY_SECS - 3600;
    {
        let conn = store.lock();
        conn.execute(
            "INSERT INTO invites (id, role, created_at, expires_at, created_by)
             VALUES ('dead', 'user', ?1, ?1, 'root')",
            [ancient as i64],
        )
        .unwrap();
    }
    assert_eq!(store.invites().unwrap().len(), 1);

    store.create_invite(&uid("root"), Role::User, 3600).unwrap();
    let ids: Vec<String> = store
        .invites()
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(
        !ids.contains(&"dead".to_owned()),
        "stale entries have to be cleaned up"
    );
    assert_eq!(ids.len(), 1);
}

// -------------------------------------------------- a shared database, migration

/// A version 1 database — the one without phone numbers. Opening it must be
/// possible with nothing lost: the users stay, the number is simply unset.
#[test]
fn an_older_database_is_migrated_in_place() {
    let path = temp_path("v1");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (
                 user_id          TEXT    PRIMARY KEY,
                 password_hash    TEXT    NOT NULL,
                 role             TEXT    NOT NULL,
                 created_at       INTEGER NOT NULL,
                 disabled         INTEGER NOT NULL DEFAULT 0,
                 password_version INTEGER NOT NULL DEFAULT 1
             );
             INSERT INTO users (user_id, password_hash, role, created_at)
                  VALUES ('alice', '$argon2id$fake', 'user', 1700000000);
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }

    let store = Store::open(&path).unwrap();
    let record = store
        .get(&uid("alice"))
        .unwrap()
        .expect("the user is in place");
    assert_eq!(record.phone, None);
    assert_eq!(record.password_hash, "$argon2id$fake");

    // And the new part of the schema works.
    store
        .set_phone(&uid("alice"), Some(&phone("79001112233")))
        .unwrap();
    store
        .add_contact(&uid("alice"), &phone("79004445566"))
        .unwrap();
    assert_eq!(store.contacts(&uid("alice")).unwrap().len(), 1);

    // Reopening an already migrated database breaks nothing.
    drop(store);
    let again = Store::open(&path).unwrap();
    assert_eq!(
        again.get(&uid("alice")).unwrap().unwrap().phone,
        Some(phone("79001112233"))
    );
    cleanup(&path);
}

/// The new version does not silently migrate an old database with two admins: the
/// single-admin index would reject it, and quietly demoting one of them is not
/// ours to decide.
#[test]
fn a_database_with_two_admins_refuses_to_migrate() {
    let path = temp_path("two-admins");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (
                 user_id          TEXT    PRIMARY KEY,
                 password_hash    TEXT    NOT NULL,
                 role             TEXT    NOT NULL,
                 created_at       INTEGER NOT NULL,
                 disabled         INTEGER NOT NULL DEFAULT 0,
                 password_version INTEGER NOT NULL DEFAULT 1,
                 phone            TEXT
             );
             INSERT INTO users (user_id, password_hash, role, created_at)
                  VALUES ('root', '$argon2id$fake', 'admin', 1700000000);
             INSERT INTO users (user_id, password_hash, role, created_at)
                  VALUES ('root2', '$argon2id$fake', 'admin', 1700000001);
             PRAGMA user_version = 2;",
        )
        .unwrap();
    }

    assert!(matches!(
        Store::open(&path),
        Err(StoreError::TooManyAdmins { count: 2, .. })
    ));

    cleanup(&path);
}

#[test]
fn two_handles_see_each_others_writes() {
    let path = temp_path("shared");
    // This is what "the server and justcallctl" looks like: two processes, one database.
    let server = Store::open(&path).unwrap();
    let ctl = Store::open(&path).unwrap();

    ctl.add(uid("alice"), PASSWORD, Role::User).unwrap();
    // No re-reads and no caches: the server sees the edit at once.
    assert_eq!(
        server.verify(&uid("alice"), PASSWORD),
        Verdict::Ok(fresh(Role::User))
    );

    ctl.add(uid("root"), PASSWORD, Role::Admin).unwrap();
    let token = ctl.create_invite(&uid("root"), Role::User, 3600).unwrap();

    // A registration through the "server" is visible to the "tool".
    server
        .redeem_invite(&token, uid("ivanov"), "new-password-1")
        .unwrap();
    assert!(ctl.get(&uid("ivanov")).unwrap().is_some());
    assert!(matches!(
        ctl.check_invite(&token),
        Err(StoreError::InviteUsed)
    ));

    cleanup(&path);
}

#[test]
fn a_legacy_json_store_is_imported_once() {
    let path = temp_path("legacy");
    let json = path.with_extension("json");
    let hash = hash_password(PASSWORD).unwrap();
    std::fs::write(
        &json,
        format!(
            r#"{{"version":2,
                "users":{{
                  "alice":{{"passwordHash":"{hash}","role":"user","createdAt":1700000000,
                            "disabled":true,"passwordVersion":3}},
                  "root":{{"passwordHash":"{hash}","role":"admin","createdAt":1700000001}}
                }},
                "invites":{{
                  "abc123":{{"role":"admin","createdAt":1700000002,"expiresAt":4102444800,
                             "createdBy":"root","revoked":false}}
                }}}}"#
        ),
    )
    .unwrap();

    let store = Store::open(&path).unwrap();
    assert_eq!(store.count().unwrap(), 2);

    let alice = store.get(&uid("alice")).unwrap().unwrap();
    assert!(alice.disabled, "flags are carried over");
    assert_eq!(
        alice.password_version, 3,
        "the password version is carried over"
    );
    assert_eq!(alice.created_at, 1_700_000_000);
    assert!(
        verify_password(&alice.password_hash, PASSWORD),
        "the hash is carried over as is — passwords are not reset"
    );
    assert_eq!(store.get(&uid("root")).unwrap().unwrap().role, Role::Admin);

    let invites = store.invites().unwrap();
    assert_eq!(invites.len(), 1);
    assert_eq!(invites[0].0, "abc123");
    assert_eq!(invites[0].1.role, Role::Admin);

    // The file is renamed so no second source of truth is left.
    assert!(!json.exists());
    assert!(json.with_extension("json.imported").exists());

    // Reopening migrates nothing a second time.
    drop(store);
    let again = Store::open(&path).unwrap();
    assert_eq!(again.count().unwrap(), 2);

    cleanup(&path);
    let _ = std::fs::remove_file(json.with_extension("json.imported"));
}

#[test]
fn without_a_legacy_file_a_fresh_database_is_simply_empty() {
    let path = temp_path("fresh");
    let store = Store::open(&path).unwrap();
    assert!(store.is_empty().unwrap());
    assert!(store.invites().unwrap().is_empty());
    cleanup(&path);
}
