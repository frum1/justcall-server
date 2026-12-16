use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Deserialize;

use super::*;

/// A throwaway key generated specifically for these tests. It signs nothing
/// but a test assertion and goes nowhere: the tests touch no network at all.
const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC3b/FD3u9cKtVe
pOmYx66ryjZxK31fXU2IMeah+3Btji4EcRv8F5Hz5YhSwjcetHb6BisEngD495hd
LjIwbTt/fKO+37JiY/mcIpDy3/iudVvIXigSBYJwZLM45SBttxEO/CQF83sdFnJz
B7jpR6vFfabImjQjAvncP9LnH6Wlp1gv1dNlcYT/I46JpW2becNe+cQQ0pSe/yCA
2+cpJlXzs8DK3hJgf0tKYNhLmon6bbn3ylQQzARma8MElC/j7qqKCWuB8gRs2F90
dGCxoPPXRhLcE3KLxv15nFMlWs+JKav5/1fxzMA+cR2MjHumZsHsUjcA+bHfV9lC
b+uYsbMrAgMBAAECggEAPEWiSvAtyqViTUI3ZNU7fcOn5sBo5dQ03Oq0goWo175v
PVNi5A5kjPReuf6JeOPH8ffj25UE8cj8vaUnpYTGl2l/LgC3Tp/VzKkI4lyYC86Q
1UGmveEkjkRwJOIYKSSNDNTpCzGIwrJ08XnYloHPnUjfa6tLNTPNoEIyTHG4Djjj
CTRTyxlaHZGLX6kQ+lYWvrMvCMnUdYIk2Mi7cNwr1P4HUoXwX2qpt61iSzqCMKzE
yCECQ7WBn4N2v4Pp9QOSrjTHKM3oy4ziWTP0pDmQ/ppiRYrMKhv9R7Bz3SfqGbyD
PglaJsiFpjub2lbnFxodYwjcgykXeWDQFkuzlvaanQKBgQDe3HC/+k5DELd70aX/
12OzylByBHTUGqyciI4Fu1EZqw4y9yPgsxJSU/RvjrQG5noMkTELVuIWU6iIYPXN
6n4H/tGwxgVk1ohe9dwpKXFZfRv9kbXR8UHtu1UT7aJfSsq4Z7CWOYLvyedYehe0
f7tThwvds7w6SVQMau59uTy7ZwKBgQDStsWjzHd9mbWG0CBH5wN+/vBnm7yTy2Dd
2PWZpsJs+JLck1egzO+DFym+tr6cAX7bIYR3+vC+ekY7EsSRmbIq78zpzKsa3W1W
gB/lTy2oFNORAjCrMP12jvWh0DFIEh1jCwKOMZcQ9X04dMI87IhdyqaPwCWOz3lp
vQbNGPDznQKBgQCJXWCVxCe3CLe/twJVhqJqsDoTfRGxpttcBINdnw6m/pta6KAR
oO6bFiplFJV8Z1U1J80OCziBwIDxxqnbiTyzmuoOxo+OjvkxZuOT73pxST8WdViX
ldgoOz5+cQuTJtt6/FaI0dwWBuH01BSGafDB1EyJE37igk4u9T4Y+jMn4wKBgQCH
rYZvZR3fsxSuvN68TaTzpgZ4QFBZvhAeaTAjgrwYXKp7+yfmc28ZstV/Zr4vR8s+
IEPi2aMgky0bpocJ1bRib0w7kzztrHxVwWRITAZy/w4Hhih+YqoiKAVD7wF8jaV8
e79mfcnu8pNxwcS8Y/Wepvk/AJNudGuSSVPSxmeIBQKBgQCvVI8nugOjW4d1SiJm
ajS7437hoiEUMzHGN1GGgYUluA96IAGsqOklI8XPUwcKK0L98Uc5ynMQKLr664WX
1659xK4vFQVI7zH6Qj9TJhWSoihcMLt9TjmpaLUYMdmH5MkNd5wJzAPfaxRCdZmf
FVoO0N1dxprgOxJE09Ak6VIS+g==
-----END PRIVATE KEY-----
";

/// The public half of [`TEST_KEY`] — the test verifies the signature with it.
const TEST_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt2/xQ97vXCrVXqTpmMeu
q8o2cSt9X11NiDHmoftwbY4uBHEb/BeR8+WIUsI3HrR2+gYrBJ4A+PeYXS4yMG07
f3yjvt+yYmP5nCKQ8t/4rnVbyF4oEgWCcGSzOOUgbbcRDvwkBfN7HRZycwe46Uer
xX2myJo0IwL53D/S5x+lpadYL9XTZXGE/yOOiaVtm3nDXvnEENKUnv8ggNvnKSZV
87PAyt4SYH9LSmDYS5qJ+m2598pUEMwEZmvDBJQv4+6qiglrgfIEbNhfdHRgsaDz
10YS3BNyi8b9eZxTJVrPiSmr+f9X8czAPnEdjIx7pmbB7FI3APmx31fZQm/rmLGz
KwIDAQAB
-----END PUBLIC KEY-----
";

#[derive(Debug, Deserialize)]
struct Claims {
    iss: String,
    scope: String,
    aud: String,
    iat: u64,
    exp: u64,
}

fn push() -> FcmPush {
    let cfg = FcmConfig {
        project_id: "justcall-test".into(),
        client_email: "justcall@justcall-test.iam.gserviceaccount.com".into(),
        private_key: TEST_KEY.into(),
        source_path: "firebase.json".into(),
    };
    FcmPush::new(&cfg, Arc::new(Store::in_memory().expect("in-memory store")))
        .expect("test key is a valid PEM")
}

#[test]
fn a_broken_key_is_refused_at_startup() {
    let cfg = FcmConfig {
        project_id: "justcall-test".into(),
        client_email: "justcall@justcall-test.iam.gserviceaccount.com".into(),
        private_key: "-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n".into(),
        source_path: "firebase.json".into(),
    };
    assert!(
        FcmPush::new(&cfg, Arc::new(Store::in_memory().unwrap())).is_err(),
        "a broken key must fail the start, not the first call"
    );
}

#[test]
fn the_oauth_assertion_says_what_google_expects() {
    let push = push();
    let now = 1_700_000_000;
    let assertion = push.assertion(now).expect("assertion is signed");

    let header = jsonwebtoken::decode_header(&assertion).expect("valid header");
    assert_eq!(header.alg, Algorithm::RS256);

    // The signature is verified for real: the key/algorithm pair drifts easily.
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[TOKEN_URL]);
    validation.set_required_spec_claims(&["exp", "aud"]);
    // The signing moment is a constant, so the expiry here is firmly in the
    // past; `exp` itself is checked below, explicitly.
    validation.validate_exp = false;
    let claims: Claims = decode(
        &assertion,
        &DecodingKey::from_rsa_pem(TEST_PUBLIC_KEY.as_bytes()).expect("valid public key"),
        &validation,
    )
    .expect("assertion verifies against its own key")
    .claims;

    assert_eq!(claims.iss, "justcall@justcall-test.iam.gserviceaccount.com");
    assert_eq!(claims.scope, SCOPE);
    assert_eq!(claims.aud, TOKEN_URL);
    assert_eq!(claims.iat, now);
    assert_eq!(claims.exp, now + ASSERTION_TTL_SECS);
}

#[tokio::test]
async fn waking_someone_without_devices_is_not_an_error() {
    let push = push();
    let user = UserId::new("alice").unwrap();
    // Not a single token in the database — the subscriber chose a permanent
    // connection, and it never gets as far as the network.
    push.wake(&user, CallId::new_v4(), &user)
        .await
        .expect("nothing to wake is not an error");
}

#[test]
fn a_long_error_body_is_cut_for_the_log() {
    let short = excerpt("  UNREGISTERED  ");
    assert_eq!(short, "UNREGISTERED");

    let long = excerpt(&"x".repeat(ERROR_EXCERPT * 2));
    assert_eq!(long.chars().count(), ERROR_EXCERPT + 1, "plus the ellipsis");
}

/// The Android client matches on these literally (`JustCallFcmService`).
#[test]
fn the_payload_is_what_the_client_expects() {
    let call_id = CallId::new_v4();
    let from = UserId::new("alice").unwrap();
    let message = &payload("device-1", call_id, &from)["message"];

    assert_eq!(message["token"], "device-1");
    assert_eq!(message["data"]["type"], "call");
    assert_eq!(message["data"]["callId"], call_id.to_string());
    assert_eq!(message["data"]["from"], "alice");
    assert_eq!(message["android"]["priority"], "HIGH");
    assert!(message.get("notification").is_none());
}
