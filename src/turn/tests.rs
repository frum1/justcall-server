use super::*;

#[test]
fn matches_openssl() {
    // The vectors are checked against the reference coturn itself is tested with:
    //   printf '%s' "<username>" | openssl dgst -sha1 -hmac "<secret>" -binary | base64
    assert_eq!(
        sign("north", "12334939:mbzrxpgjys"),
        "Iq7YXkRon8YXJfdN1Ke9EZOw1UE="
    );
    assert_eq!(
        sign("secret", "1234567890:alice"),
        "yV/uOCROwSMIHIR10ELJMfC1ch0="
    );
}

#[test]
fn username_is_expiry_colon_user() {
    let mut cfg = crate::config::Config::for_tests();
    cfg.turn_secret = "s3cret".into();
    cfg.turn_ttl_secs = 3600;

    let creds = credentials(&cfg, &UserId::new("alice").unwrap());
    let (expiry, user) = creds.username.split_once(':').expect("expiry:user");
    assert_eq!(user, "alice");
    let expiry: u64 = expiry.parse().unwrap();
    let now = now_unix();
    assert!(expiry > now + 3500 && expiry <= now + 3600);
    assert_eq!(creds.ttl_secs, 3600);
    assert!(!creds.credential.is_empty());
    assert!(!creds.credential.contains("s3cret"));
}
