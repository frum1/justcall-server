use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

fn temp_path(tag: &str) -> std::path::PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!("justcall-env-{}-{}-{tag}", std::process::id(), n));
    path
}

fn entries() -> Vec<(&'static str, String)> {
    vec![
        ("TURN_SECRET", "turn-value".to_owned()),
        ("JWT_SECRET", "jwt-value".to_owned()),
    ]
}

#[test]
fn generated_secrets_are_long_random_and_env_safe() {
    let a = generate();
    let b = generate();
    assert_ne!(a, b, "two calls must produce different secrets");
    // 32 bytes of base64url without padding.
    assert_eq!(a.len(), 43);
    assert!(a.len() >= crate::config::MIN_JWT_SECRET_LEN);
    // No quotes, no spaces, no '=' — otherwise the .env line falls apart.
    assert!(
        a.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "unexpected characters in {a}"
    );
}

#[test]
fn creates_the_env_file_when_there_is_none() {
    let path = temp_path("create");
    persist(&path, &entries()).unwrap();

    let written = fs::read_to_string(&path).unwrap();
    assert!(written.contains("TURN_SECRET=turn-value"));
    assert!(written.contains("JWT_SECRET=jwt-value"));
    assert!(written.contains("Generated automatically"));

    // A file holding secrets must not be readable by anyone else.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode {:o}", mode & 0o777);
    }

    let _ = fs::remove_file(path);
}

#[test]
fn appends_without_touching_what_was_there() {
    let path = temp_path("append");
    fs::write(
        &path,
        "BIND_ADDR=0.0.0.0:8080\nTURN_URLS=turn:example.com:3478\n",
    )
    .unwrap();

    persist(&path, &entries()).unwrap();

    let written = fs::read_to_string(&path).unwrap();
    assert!(written.starts_with("BIND_ADDR=0.0.0.0:8080\n"), "{written}");
    assert!(written.contains("TURN_URLS=turn:example.com:3478"));
    assert!(written.contains("JWT_SECRET=jwt-value"));

    let _ = fs::remove_file(path);
}

#[test]
fn does_not_glue_the_new_key_to_an_unterminated_line() {
    let path = temp_path("newline");
    // A file with no trailing newline is the usual result of a manual edit.
    fs::write(&path, "RUST_LOG=info").unwrap();

    persist(&path, &entries()).unwrap();

    let written = fs::read_to_string(&path).unwrap();
    assert!(
        written.lines().any(|line| line == "RUST_LOG=info"),
        "the existing line ran into the new one: {written:?}"
    );
    assert!(written.lines().any(|line| line == "JWT_SECRET=jwt-value"));

    let _ = fs::remove_file(path);
}

#[test]
fn persisting_twice_keeps_both_blocks_readable() {
    let path = temp_path("twice");
    persist(&path, &[("JWT_SECRET", "first".to_owned())]).unwrap();
    persist(&path, &[("TURN_SECRET", "second".to_owned())]).unwrap();

    let written = fs::read_to_string(&path).unwrap();
    assert!(written.lines().any(|l| l == "JWT_SECRET=first"));
    assert!(written.lines().any(|l| l == "TURN_SECRET=second"));

    let _ = fs::remove_file(path);
}

#[test]
fn unwritable_location_reports_an_error_instead_of_panicking() {
    let path = temp_path("nodir").join("nested").join(".env");
    assert!(persist(&path, &entries()).is_err());
    // The same path through announce: the server must survive a failed save.
    announce_and_persist(Some(&path), &entries());
    announce_and_persist(None, &entries());
}
