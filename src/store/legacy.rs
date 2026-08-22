//! Migrating the data from `users.json` into the database.
//!
//! Needed exactly once per install: once the database exists the file is never
//! read again. We rename it after the migration so no second source of truth
//! is left, but we do not delete it — let it sit there as a backup.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{Role, Store};
use crate::auth::UserId;
use crate::errors::StoreError;

/// The file format of versions 1 and 2. We read both: the only differences
/// were invites and the password version, and both are optional.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileFormat {
    #[serde(default)]
    users: BTreeMap<String, LegacyUser>,
    #[serde(default)]
    invites: BTreeMap<String, LegacyInvite>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyUser {
    password_hash: String,
    role: Role,
    created_at: u64,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    password_version: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyInvite {
    role: Role,
    created_at: u64,
    expires_at: u64,
    created_by: String,
    #[serde(default)]
    used_at: Option<u64>,
    #[serde(default)]
    used_by: Option<String>,
    #[serde(default)]
    revoked: bool,
}

/// Looks for `users.json` next to the database and migrates its contents.
pub fn import_if_present(store: &Store) -> Result<(), StoreError> {
    let Some(path) = legacy_path(store.path()) else {
        return Ok(());
    };
    if !path.exists() {
        return Ok(());
    }

    let raw = std::fs::read_to_string(&path).map_err(|source| StoreError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let file: FileFormat = serde_json::from_str(&raw).map_err(|source| StoreError::Parse {
        path: path.display().to_string(),
        source,
    })?;

    let (users, invites) = write(store, &file)?;
    let backup = path.with_extension("json.imported");
    if let Err(err) = std::fs::rename(&path, &backup) {
        // The data is in the database already; a failed rename is survivable,
        // but worth saying out loud.
        tracing::warn!(path = %path.display(), %err,
            "imported the legacy store but could not rename the file");
    }
    tracing::info!(
        from = %path.display(), backup = %backup.display(),
        users, invites,
        "imported the legacy JSON store into the database"
    );
    Ok(())
}

/// Writes in a single transaction: half the users migrated is worse than none
/// migrated at all.
fn write(store: &Store, file: &FileFormat) -> Result<(usize, usize), StoreError> {
    let mut conn = store.conn.lock().expect("store connection mutex");
    let tx = conn.transaction().map_err(|e| store.db(e))?;

    let mut users = 0;
    for (login, record) in &file.users {
        // A login that fails validation could never get into the file before;
        // if one did, skip it loudly instead of failing the whole migration.
        let Ok(user) = UserId::new(login.clone()) else {
            tracing::error!(user = %login, "skipping an invalid login while importing");
            continue;
        };
        tx.execute(
            "INSERT OR REPLACE INTO users
                (user_id, password_hash, role, created_at, disabled, password_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                user.as_str(),
                record.password_hash,
                record.role.as_str(),
                record.created_at as i64,
                record.disabled as i64,
                record.password_version.max(1) as i64,
            ],
        )
        .map_err(|e| store.db(e))?;
        users += 1;
    }

    let mut invites = 0;
    for (id, invite) in &file.invites {
        tx.execute(
            "INSERT OR REPLACE INTO invites
                (id, role, created_at, expires_at, created_by, used_at, used_by, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                id,
                invite.role.as_str(),
                invite.created_at as i64,
                invite.expires_at as i64,
                invite.created_by,
                invite.used_at.map(|v| v as i64),
                invite.used_by,
                invite.revoked as i64,
            ],
        )
        .map_err(|e| store.db(e))?;
        invites += 1;
    }

    tx.commit().map_err(|e| store.db(e))?;
    Ok((users, invites))
}

/// `…/users.db` → `…/users.json`. The path comes from the database itself so
/// the migration works even when the directory is not the working one.
fn legacy_path(db: &Path) -> Option<PathBuf> {
    if db.as_os_str() == ":memory:" {
        return None;
    }
    Some(db.with_extension("json"))
}
