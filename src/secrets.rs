//! Secrets nobody set: generating them on the first start.
//!
//! Demanding a made-up `JWT_SECRET` just to get the server up is a bad trade:
//! in practice it ends in a copy-paste from the example, i.e. a key everybody
//! knows. So a missing secret generates itself.
//!
//! The secret is then **appended to the env file** rather than kept in memory.
//! Otherwise every restart would change the signing key and invalidate every
//! issued token, and there would be nowhere to read a generated `TURN_SECRET`
//! from in order to hand it to coturn.
//!
//! A docker install never gets that far: `install.sh` generates the secrets
//! before the first start — coturn reads them from the same `.env`.
//!
//! The values themselves are never logged (§8, §13) — only the fact of it.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

// The randomness comes from the argon2 dependency: pulling in a separate crate
// for 32 bytes is not worth it.
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// 256 bits: the norm both for HS256 and for coturn's `static-auth-secret`.
const SECRET_BYTES: usize = 32;

/// A cryptographically strong secret as a string fit for an env file.
pub fn generate() -> String {
    let mut buf = [0u8; SECRET_BYTES];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Reports the generated secrets and tries to save them.
///
/// A failed save is no reason not to start: the server works, the secret just
/// lives until the next restart. That is said out loud.
pub fn announce_and_persist(env_file: Option<&Path>, generated: &[(&'static str, String)]) {
    for (key, _) in generated {
        match *key {
            "TURN_SECRET" => tracing::warn!(
                "TURN_SECRET was not set and has been generated. coturn needs the \
                 same secret: with docker it reads it from this very .env (restart \
                 the stack), on a manual install it is static-auth-secret in \
                 turnserver.conf. While the two differ, coturn rejects the \
                 credentials and media has no fallback path"
            ),
            "JWT_SECRET" => tracing::warn!("JWT_SECRET was not set and has been generated"),
            other => tracing::warn!(key = other, "secret was not set and has been generated"),
        }
    }

    let Some(path) = env_file else {
        // dotenvy found no file and did not say where to look for one.
        tracing::error!(
            "nowhere to save the generated secrets: no env file was found. Set \
             them through the environment, otherwise every issued token becomes \
             invalid after a restart"
        );
        return;
    };

    match persist(path, generated) {
        Ok(()) => tracing::info!(
            path = %path.display(),
            keys = generated.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", "),
            "generated secrets written"
        ),
        Err(err) => tracing::error!(
            path = %path.display(), %err,
            "could not save the generated secrets: after a restart the signing \
             key changes and every issued token becomes invalid"
        ),
    }
}

/// Appends `KEY=value` to the end of the env file, creating it if needed.
pub fn persist(env_file: &Path, entries: &[(&'static str, String)]) -> io::Result<()> {
    let existing = fs::read(env_file);
    let is_new = existing.is_err();
    // A file with no trailing newline would run our key into someone else's line.
    let needs_newline = existing
        .as_ref()
        .is_ok_and(|bytes| !bytes.is_empty() && !bytes.ends_with(b"\n"));

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(env_file)?;
    if needs_newline {
        file.write_all(b"\n")?;
    }
    file.write_all("\n# Generated automatically on the first start.\n".as_bytes())?;
    for (key, value) in entries {
        writeln!(file, "{key}={value}")?;
    }
    file.sync_all()?;

    // We tighten permissions only on a file we created ourselves: on someone
    // else's that is the owner's call, not ours.
    if is_new {
        restrict_permissions(env_file)?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests;
