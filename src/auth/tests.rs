use jsonwebtoken::{EncodingKey, Header};

use super::*;
use crate::store::{Credentials, Role};

const PASSWORD: &str = "correct horse battery";

/// A store holding alice (regular) and root (admin).
fn store() -> Arc<Store> {
    let store = Store::in_memory().unwrap();
    store.add(uid("alice"), PASSWORD, Role::User).unwrap();
    store.add(uid("root"), PASSWORD, Role::Admin).unwrap();
    Arc::new(store)
}

fn uid(s: &str) -> UserId {
    UserId::new(s).unwrap()
}

/// The credentials of a freshly created user.
fn fresh(role: Role) -> Credentials {
    Credentials {
        role,
        password_version: 1,
    }
}

fn header(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    headers
}

// ------------------------------------------------------------------- UserId

#[test]
fn user_id_validation() {
    assert!(UserId::new("alice").is_ok());
    assert!(UserId::new("a_b-9").is_ok());
    assert!(UserId::new("ab").is_err(), "too short");
    assert!(UserId::new("a".repeat(33)).is_err(), "too long");
    assert!(UserId::new("Alice").is_err(), "uppercase");
    assert!(UserId::new("al ice").is_err(), "space");
    assert!(UserId::new("али").is_err(), "non-ascii");
}

// ---------------------------------------------------------------------- JWT

#[test]
fn issued_token_verifies_and_carries_the_role() {
    let cfg = Config::for_tests();
    let (token, ttl) = issue(&cfg, &uid("root"), fresh(Role::Admin)).unwrap();
    assert_eq!(ttl, cfg.jwt_ttl_secs);

    let claims = verify(&cfg, &token).unwrap();
    assert_eq!(claims.sub, "root");
    assert_eq!(claims.role, Role::Admin);
    assert_eq!(claims.exp, claims.iat + cfg.jwt_ttl_secs);
}

#[test]
fn token_signed_with_another_secret_is_rejected() {
    let mine = Config::for_tests();
    let mut theirs = Config::for_tests();
    theirs.jwt_secret = "a-completely-different-secret-key!".into();

    let (token, _) = issue(&theirs, &uid("alice"), fresh(Role::User)).unwrap();
    assert_eq!(verify(&mine, &token), Err(AuthError::InvalidToken));
}

#[test]
fn expired_token_is_reported_separately() {
    let cfg = Config::for_tests();
    // The library allows a minute of clock skew, so "expired" has to be
    // comfortably further back than that.
    let now = now_unix();
    let claims = Claims {
        sub: "alice".into(),
        role: Role::User,
        pv: 1,
        iat: now - 7200,
        exp: now - 3600,
    };
    let token = jsonwebtoken::encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
    )
    .unwrap();

    assert_eq!(verify(&cfg, &token), Err(AuthError::Expired));
}

#[test]
fn garbage_is_not_a_token() {
    let cfg = Config::for_tests();
    for junk in ["", "abc", "a.b.c", "Bearer x"] {
        assert!(verify(&cfg, junk).is_err(), "{junk:?} passed verification");
    }
}

// ----------------------------------------------------------------- identify

#[test]
fn identity_comes_from_the_store_not_from_the_token() {
    let cfg = Config::for_tests();
    let shared = store();

    // The token claims alice is an admin. The store says otherwise.
    let (token, _) = issue(&cfg, &uid("alice"), fresh(Role::Admin)).unwrap();
    let identity = identify(&cfg, &shared, &token).unwrap();
    assert_eq!(identity.credentials.role, Role::User);
    assert_eq!(identity.require_admin(), Err(AuthError::Forbidden));

    let (token, _) = issue(&cfg, &uid("root"), fresh(Role::Admin)).unwrap();
    assert!(
        identify(&cfg, &shared, &token)
            .unwrap()
            .require_admin()
            .is_ok()
    );
}

#[test]
fn deleted_user_loses_access_immediately() {
    let cfg = Config::for_tests();
    let shared = store();
    let (token, _) = issue(&cfg, &uid("alice"), fresh(Role::User)).unwrap();
    assert!(identify(&cfg, &shared, &token).is_ok());

    shared.remove(&uid("alice")).unwrap();

    assert_eq!(
        identify(&cfg, &shared, &token),
        Err(AuthError::InvalidToken),
        "an issued token must not outlive the user it was issued to"
    );
}

#[test]
fn disabled_user_loses_access_immediately() {
    let cfg = Config::for_tests();
    let shared = store();
    let (token, _) = issue(&cfg, &uid("alice"), fresh(Role::User)).unwrap();

    shared.set_disabled(&uid("alice"), true).unwrap();

    assert_eq!(identify(&cfg, &shared, &token), Err(AuthError::Disabled));
}

// ------------------------------------------------------------ token extraction

#[tokio::test]
async fn header_token_wins_and_query_works() {
    let cfg = Arc::new(Config::for_tests());
    let shared = store();
    let (token, _) = issue(&cfg, &uid("alice"), fresh(Role::User)).unwrap();

    assert_eq!(
        authenticate(&cfg, &shared, &header(&token), None)
            .await
            .unwrap()
            .user
            .as_str(),
        "alice"
    );
    // A browser cannot set headers on a WebSocket. A token from the query is
    // always accepted here: whether to allow it at all is up to `ws.rs`, by `DEBUG_UI`.
    assert_eq!(
        authenticate(&cfg, &shared, &HeaderMap::new(), Some(&token))
            .await
            .unwrap()
            .user
            .as_str(),
        "alice"
    );
    assert_eq!(
        bearer(&header("a"), Some("b")),
        Some("a"),
        "the header wins over the query"
    );
}

#[tokio::test]
async fn missing_and_malformed_credentials() {
    let cfg = Arc::new(Config::for_tests());
    let shared = store();

    assert_eq!(
        authenticate(&cfg, &shared, &HeaderMap::new(), None).await,
        Err(AuthError::MissingToken)
    );
    assert_eq!(
        authenticate(&cfg, &shared, &HeaderMap::new(), Some("nonsense")).await,
        Err(AuthError::InvalidToken)
    );

    let mut basic = HeaderMap::new();
    basic.insert(AUTHORIZATION, "Basic alice:secret".parse().unwrap());
    assert_eq!(bearer(&basic, None), None, "Basic is not Bearer");
}
