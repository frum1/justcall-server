//! The store of users and invites on top of SQLite.
//!
//! Why a database and not a file: there are two writers — `justcallctl` and the
//! server itself (registration by invite). With JSON that took inter-process
//! locking, re-reading by mtime and a format version inside the file itself;
//! any version mismatch turned into "the file changed, but I cannot read it".
//! SQLite removes all of it at once: transactions instead of locks, shared state
//! instead of caches, `PRAGMA user_version` instead of a home-made field.
//!
//! One connection behind a mutex, not a pool: the queries here take microseconds
//! (tens of users), and the only expensive operation — argon2 — runs **outside**
//! the lock, deliberately.
//!
//! Plaintext passwords are neither stored nor logged anywhere.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::password_hash::{SaltString, rand_core::OsRng};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::UserId;
use crate::errors::StoreError;

mod legacy;

/// The minimum password length. The upper bound keeps argon2 from grinding
/// forever on a megabyte somebody slipped in.
pub const MIN_PASSWORD_LEN: usize = 8;
pub const MAX_PASSWORD_LEN: usize = 256;

/// How many numbers fit into one person's address book. The limit is not about
/// space in the database but about not letting the book be used for enumeration:
/// every number is a claim on a connection with somebody else.
pub const MAX_CONTACTS: usize = 1000;

/// How many devices of one account the server agrees to wake. Not about space in
/// the database: an FCM token lives long, reinstalls and firmware changes leave
/// dead records behind, and without a cap the list grows forever. The extra ones
/// are evicted by how long ago they were refreshed.
pub const MAX_PUSH_TOKENS: usize = 10;

/// The push token length ceiling. A real FCM token is about 160–300 characters;
/// the margin is generous so the constant need not be rewritten after Google.
pub const MAX_PUSH_TOKEN_LEN: usize = 4096;

/// The key the JWT signing secret is kept under (see [`Store::secret_or_create`]).
pub const JWT_SECRET_KEY: &str = "jwt_secret";

/// Spent invites are kept for history, but not forever.
const INVITE_HISTORY_SECS: u64 = 30 * 24 * 3600;

/// The schema version in `PRAGMA user_version`. Grows with every migration.
const SCHEMA_VERSION: i32 = 5;

/// How long to wait when another process holds the database.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Can make calls. Nothing more.
    User,
    /// Plus access to `/admin/*`.
    Admin,
}

impl Role {
    pub fn is_admin(self) -> bool {
        self == Role::Admin
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::User => "user",
            Role::Admin => "admin",
        }
    }

    fn parse(raw: &str) -> Role {
        match raw {
            "admin" => Role::Admin,
            // A role outside the dictionary is data corruption; lowering the
            // privileges is safer than handing out somebody else's.
            _ => Role::User,
        }
    }
}

// -------------------------------------------------------------------- platform

/// Where the push token came from. The server does not interpret this value — it
/// helps the administrator work out "why this phone gets no wake-up call" and
/// leaves room for APNs, should it ever show up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Android,
    Ios,
    Web,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Android => "android",
            Platform::Ios => "ios",
            Platform::Web => "web",
        }
    }
}

// --------------------------------------------------------------- phone number

/// How many digits count as a number. The bounds are deliberately wide: E.164
/// allows up to 15 digits, but internal and service numbers live beyond it.
pub const MIN_PHONE_DIGITS: usize = 5;
pub const MAX_PHONE_DIGITS: usize = 20;

/// The phone number — what subscribers find each other by.
///
/// Ownership of a number is **not verified**: no call, no SMS, no code. A number
/// is a shared secret between two people who know each other, not an identity
/// document, and the whole scheme rests on both sides writing each other down.
///
/// The canonical form is digits only: `+7 (900) 123-45-67` and `79001234567` are
/// the same number, otherwise visibility would depend on who put the brackets
/// where. The leading `+` is dropped too: it distinguishes nothing and makes it
/// easy to miss a contact.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Phone(String);

impl Phone {
    pub fn new(raw: &str) -> Result<Phone, String> {
        // Separators are a matter of taste; letters in a number mean the person
        // typed something that is not a number, and dropping them silently is wrong.
        if let Some(bad) = raw
            .chars()
            .find(|c| !c.is_ascii_digit() && !" +-()".contains(*c))
        {
            return Err(format!("invalid character {bad:?}"));
        }
        let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
        if digits.len() < MIN_PHONE_DIGITS || digits.len() > MAX_PHONE_DIGITS {
            return Err(format!(
                "a number must hold {MIN_PHONE_DIGITS}..={MAX_PHONE_DIGITS} digits"
            ));
        }
        Ok(Phone(digits))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Phone {
    /// Through `pad` — for the sake of `{:<16}` in `justcallctl`'s table output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub password_hash: String,
    pub role: Role,
    /// The unix time of creation, seconds.
    pub created_at: u64,
    /// A disabled user neither signs in nor connects.
    pub disabled: bool,
    /// Their own number; `None` means unset, and then nobody sees the subscriber.
    pub phone: Option<Phone>,
    /// Grows on every password change and goes into the token. A token with a
    /// stale version is rejected — otherwise changing a leaked password would
    /// achieve nothing until the token expired.
    ///
    /// A counter, not a timestamp: `iat` in a JWT has one-second resolution, and
    /// a token issued in the same second as the password change would slip through.
    pub password_version: u64,
}

impl UserRecord {
    fn from_row(row: &Row) -> rusqlite::Result<UserRecord> {
        Ok(UserRecord {
            password_hash: row.get("password_hash")?,
            role: Role::parse(&row.get::<_, String>("role")?),
            created_at: row.get::<_, i64>("created_at")? as u64,
            disabled: row.get::<_, i64>("disabled")? != 0,
            // In the database the number is already canonical — no need to recheck.
            phone: row.get::<_, Option<String>>("phone")?.map(Phone),
            password_version: row.get::<_, i64>("password_version")? as u64,
        })
    }
}

/// Everything needed to issue a token after a successful check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Credentials {
    pub role: Role,
    pub password_version: u64,
}

/// The result of a password check. The reasons must not be told apart on the
/// outside (user enumeration), but they do have to be logged and handled inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok(Credentials),
    BadCredentials,
    Disabled,
}

/// An invite is a one-shot link a person creates their account with.
///
/// The database holds the SHA-256 of the token: a database leak yields no usable
/// links. Argon2 is neither needed nor helpful here — the token already carries
/// 256 bits of entropy, and a slow hash on a public endpoint would be a DoS vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteRecord {
    /// The role the registering user will get.
    pub role: Role,
    pub created_at: u64,
    pub expires_at: u64,
    /// Who issued it — for working out "where did this user come from".
    pub created_by: String,
    pub used_at: Option<u64>,
    pub used_by: Option<String>,
    pub revoked: bool,
}

impl InviteRecord {
    fn from_row(row: &Row) -> rusqlite::Result<InviteRecord> {
        Ok(InviteRecord {
            role: Role::parse(&row.get::<_, String>("role")?),
            created_at: row.get::<_, i64>("created_at")? as u64,
            expires_at: row.get::<_, i64>("expires_at")? as u64,
            created_by: row.get("created_by")?,
            used_by: row.get("used_by")?,
            used_at: row.get::<_, Option<i64>>("used_at")?.map(|v| v as u64),
            revoked: row.get::<_, i64>("revoked")? != 0,
        })
    }

    pub fn state(&self, now: u64) -> InviteState {
        if self.used_at.is_some() {
            InviteState::Used
        } else if self.revoked {
            InviteState::Revoked
        } else if now >= self.expires_at {
            InviteState::Expired
        } else {
            InviteState::Active
        }
    }

    /// The refusal reason for the client; `Ok(())` means the invite is usable.
    fn usable(&self, now: u64) -> Result<(), StoreError> {
        match self.state(now) {
            InviteState::Active => Ok(()),
            InviteState::Used => Err(StoreError::InviteUsed),
            InviteState::Revoked => Err(StoreError::InviteRevoked),
            InviteState::Expired => Err(StoreError::InviteExpired),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteState {
    Active,
    Used,
    Revoked,
    Expired,
}

impl InviteState {
    pub fn as_str(self) -> &'static str {
        match self {
            InviteState::Active => "active",
            InviteState::Used => "used",
            InviteState::Revoked => "revoked",
            InviteState::Expired => "expired",
        }
    }
}

/// The token hash — also the primary key and the invite identifier.
pub fn invite_id(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The short form for display and for `invite revoke`.
pub fn short_id(id: &str) -> &str {
    &id[..12.min(id.len())]
}

// ---------------------------------------------------------------------- Store

/// The store. The same type for the server and for `justcallctl`: with a shared
/// database there is no longer any point splitting it into "reader" and "writer".
#[derive(Debug)]
pub struct Store {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Store {
    /// Opens the database, creates it if needed and migrates the data from the old
    /// `users.json` when one is lying next to it.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        let fresh = !path.exists();
        if fresh {
            // Permissions are set before any hashes appear in the file: SQLite
            // creates the `-wal`/`-shm` journals with the main file's permissions.
            create_private_file(&path)?;
        }

        let conn = Connection::open(&path).map_err(|source| StoreError::Db {
            path: path.display().to_string(),
            source,
        })?;
        let store = Store {
            conn: Mutex::new(conn),
            path,
        };
        store.prepare()?;
        if fresh {
            legacy::import_if_present(&store)?;
        }
        Ok(store)
    }

    /// An in-memory database — for the tests and only for them.
    pub fn in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().map_err(|source| StoreError::Db {
            path: ":memory:".into(),
            source,
        })?;
        let store = Store {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
        };
        store.prepare()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The working mode and the schema. WAL so a reader does not block a writer:
    /// the server reads on every connection, `justcallctl` writes whenever.
    fn prepare(&self) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.busy_timeout(BUSY_TIMEOUT).map_err(|e| self.db(e))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| self.db(e))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| self.db(e))?;
        // A connection setting, not a database one: without it the contacts'
        // `ON DELETE CASCADE` is a mere comment, and a deleted user leaves their
        // address book behind.
        conn.pragma_update(None, "foreign_keys", true)
            .map_err(|e| self.db(e))?;

        let version: i32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| self.db(e))?;
        // A database from the future: we cannot continue, the schema is unknown.
        if version > SCHEMA_VERSION {
            return Err(StoreError::Version {
                path: self.path.display().to_string(),
                found: version as u32,
                expected: SCHEMA_VERSION as u32,
            });
        }
        if version < SCHEMA_VERSION {
            // Migrations run before SCHEMA, one per version: `IF NOT EXISTS`
            // creates what is missing entirely, but adds no column to a table
            // that already exists, and an index over it needs it in place.
            if version == 1 {
                conn.execute("ALTER TABLE users ADD COLUMN phone TEXT", [])
                    .map_err(|e| self.db(e))?;
            }
            if (1..3).contains(&version) {
                // version 0 — there is no users table at all, nothing to count.
                // version 1..=2 — it exists already, and up to this version there
                // could be any number of admins; the index below would reject such
                // a database and fail the start mid-migration — better to refuse
                // right away, in plain words and before writing the schema.
                let admins: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM users WHERE role = 'admin'",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|e| self.db(e))?;
                if admins > 1 {
                    return Err(StoreError::TooManyAdmins {
                        path: self.path.display().to_string(),
                        count: admins as usize,
                    });
                }
            }
        }

        // SCHEMA runs on **every** open, not only when the version moved. Every
        // statement in it is `CREATE ... IF NOT EXISTS`, so this is idempotent and
        // costs a few microseconds — and a table added to SCHEMA by a later build
        // has to reach a database that already carries the current version.
        // Gating it behind the version bump means such a table is never created
        // at all, and the first query against it fails at start-up.
        conn.execute_batch(SCHEMA).map_err(|e| self.db(e))?;

        if version < SCHEMA_VERSION {
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(|e| self.db(e))?;
        }
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().expect("store connection mutex")
    }

    /// A busy database is not a breakage but a reason to retry: upstairs it turns
    /// into a 503, not a 500.
    fn db(&self, source: rusqlite::Error) -> StoreError {
        if matches!(
            source.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
        ) {
            return StoreError::Locked {
                path: self.path.display().to_string(),
            };
        }
        StoreError::Db {
            path: self.path.display().to_string(),
            source,
        }
    }

    // ------------------------------------------------------------------- users

    pub fn count(&self) -> Result<usize, StoreError> {
        let conn = self.lock();
        conn.query_row("SELECT count(*) FROM users", [], |row| row.get::<_, i64>(0))
            .map(|n| n as usize)
            .map_err(|e| self.db(e))
    }

    pub fn is_empty(&self) -> Result<bool, StoreError> {
        Ok(self.count()? == 0)
    }

    pub fn get(&self, user: &UserId) -> Result<Option<UserRecord>, StoreError> {
        let conn = self.lock();
        conn.query_row(
            "SELECT * FROM users WHERE user_id = ?1",
            params![user.as_str()],
            UserRecord::from_row,
        )
        .optional()
        .map_err(|e| self.db(e))
    }

    pub fn list(&self) -> Result<Vec<(UserId, UserRecord)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT * FROM users ORDER BY user_id")
            .map_err(|e| self.db(e))?;
        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get("user_id")?;
                Ok((id, UserRecord::from_row(row)?))
            })
            .map_err(|e| self.db(e))?;

        let mut users = Vec::new();
        for row in rows {
            let (id, record) = row.map_err(|e| self.db(e))?;
            match UserId::new(id.clone()) {
                Ok(user) => users.push((user, record)),
                // A row that should never have appeared: we do not drop the whole
                // list over one broken record, but we say so loudly.
                Err(msg) => tracing::error!(user = %id, %msg, "invalid login in the database"),
            }
        }
        Ok(users)
    }

    pub fn add(&self, user: UserId, password: &str, role: Role) -> Result<(), StoreError> {
        // Hashing happens before taking the connection: there is no reason to keep
        // the database busy for tens of milliseconds.
        let hash = hash_password(password)?;
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| self.db(e))?;
        self.ensure_room_for_admin(&tx, role)?;
        insert_user(&tx, &user, &hash, role).map_err(|err| self.on_insert(err, &user))?;
        tx.commit().map_err(|e| self.db(e))
    }

    /// Refuses when `role` is `admin` and one exists already: there is exactly one
    /// of them, and they are in charge.
    ///
    /// The explicit check is needed where a new row is written (`add`,
    /// `redeem_invite`): a conflict on the partial unique index [`users_by_role`]
    /// is indistinguishable there from a conflict on a taken login without parsing
    /// the SQLite error text, and that is not worth relying on. `set_role` changes
    /// only the role of an existing row, so the conflict there is unambiguous and
    /// no check is needed — see the `ConstraintViolation` catch there.
    ///
    /// The index itself remains the insurance against a race between this check and
    /// the write, in both cases.
    fn ensure_room_for_admin(&self, conn: &Connection, role: Role) -> Result<(), StoreError> {
        if !role.is_admin() {
            return Ok(());
        }
        let taken: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE role = 'admin')",
                [],
                |row| row.get(0),
            )
            .map_err(|e| self.db(e))?;
        if taken {
            return Err(StoreError::AdminAlreadyExists);
        }
        Ok(())
    }

    pub fn set_password(&self, user: &UserId, password: &str) -> Result<(), StoreError> {
        let hash = hash_password(password)?;
        let conn = self.lock();
        let changed = conn
            .execute(
                "UPDATE users
                    SET password_hash = ?2, password_version = password_version + 1
                  WHERE user_id = ?1",
                params![user.as_str(), hash],
            )
            .map_err(|e| self.db(e))?;
        expect_one(changed, user)
    }

    /// Changes the role. A demotion always goes through; a promotion to `admin`
    /// only when it is the same administrator (reassigning the same role is not a
    /// second admin) or when there is no admin at all: there is exactly one.
    /// The row is the same one, so a conflict on [`users_by_role`] is unambiguous —
    /// it cannot be confused with anything but a second admin.
    pub fn set_role(&self, user: &UserId, role: Role) -> Result<(), StoreError> {
        let conn = self.lock();
        let changed = conn
            .execute(
                "UPDATE users SET role = ?2 WHERE user_id = ?1",
                params![user.as_str(), role.as_str()],
            )
            .map_err(|err| match err.sqlite_error_code() {
                Some(rusqlite::ErrorCode::ConstraintViolation) => StoreError::AdminAlreadyExists,
                _ => self.db(err),
            })?;
        expect_one(changed, user)
    }

    pub fn set_disabled(&self, user: &UserId, disabled: bool) -> Result<(), StoreError> {
        let conn = self.lock();
        let changed = conn
            .execute(
                "UPDATE users SET disabled = ?2 WHERE user_id = ?1",
                params![user.as_str(), disabled as i64],
            )
            .map_err(|e| self.db(e))?;
        expect_one(changed, user)
    }

    pub fn remove(&self, user: &UserId) -> Result<(), StoreError> {
        let conn = self.lock();
        let changed = conn
            .execute(
                "DELETE FROM users WHERE user_id = ?1",
                params![user.as_str()],
            )
            .map_err(|e| self.db(e))?;
        expect_one(changed, user)
    }

    /// Computes argon2 **outside** the lock: verifying a password takes tens of
    /// milliseconds, and holding the connection through it would queue up every
    /// single query to the database.
    pub fn verify(&self, user: &UserId, password: &str) -> Verdict {
        let record = match self.get(user) {
            Ok(record) => record,
            Err(err) => {
                tracing::error!(%user, %err, "cannot read the user record");
                return Verdict::BadCredentials;
            }
        };

        match record {
            Some(record) => {
                // The password is verified for a disabled user too: otherwise the
                // response time would reveal that such an account exists.
                let ok = verify_password(&record.password_hash, password);
                match (ok, record.disabled) {
                    (true, false) => Verdict::Ok(Credentials {
                        role: record.role,
                        password_version: record.password_version,
                    }),
                    (true, true) => Verdict::Disabled,
                    (false, _) => Verdict::BadCredentials,
                }
            }
            None => {
                // We compute a dummy hash so that the response time cannot tell a
                // non-existent user from a wrong password.
                let _ = verify_password(decoy_hash(), password);
                Verdict::BadCredentials
            }
        }
    }

    // ------------------------------------------------------ numbers and contacts

    /// Sets or clears one's own number. `None` clears it: the person immediately
    /// disappears from the directory of everyone who added them.
    pub fn set_phone(&self, user: &UserId, phone: Option<&Phone>) -> Result<(), StoreError> {
        let conn = self.lock();
        let changed = conn
            .execute(
                "UPDATE users SET phone = ?2 WHERE user_id = ?1",
                params![user.as_str(), phone.map(Phone::as_str)],
            )
            .map_err(|err| match err.sqlite_error_code() {
                // We do not say whose number it is: otherwise a taken number could
                // be used to check whether a person is registered.
                Some(rusqlite::ErrorCode::ConstraintViolation) => StoreError::PhoneTaken,
                _ => self.db(err),
            })?;
        expect_one(changed, user)
    }

    /// The whole address book, in the order things were added.
    pub fn contacts(&self, owner: &UserId) -> Result<Vec<Phone>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT phone FROM contacts WHERE owner = ?1 ORDER BY created_at, phone")
            .map_err(|e| self.db(e))?;
        let rows = stmt
            .query_map(params![owner.as_str()], |row| row.get::<_, String>(0))
            .map_err(|e| self.db(e))?;
        rows.map(|row| row.map(Phone).map_err(|e| self.db(e)))
            .collect()
    }

    /// `false` means the number was in the book already. A repeat is not an error:
    /// the client may add a number from the phone's address book without checking.
    pub fn add_contact(&self, owner: &UserId, phone: &Phone) -> Result<bool, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| self.db(e))?;

        // We count in the same transaction as we insert: otherwise two concurrent
        // requests slip past the limit.
        let count: i64 = tx
            .query_row(
                "SELECT count(*) FROM contacts WHERE owner = ?1",
                params![owner.as_str()],
                |row| row.get(0),
            )
            .map_err(|e| self.db(e))?;
        if count as usize >= MAX_CONTACTS {
            return Err(StoreError::TooManyContacts { max: MAX_CONTACTS });
        }

        let added = tx
            .execute(
                "INSERT OR IGNORE INTO contacts (owner, phone, created_at) VALUES (?1, ?2, ?3)",
                params![owner.as_str(), phone.as_str(), now_unix() as i64],
            )
            // `OR IGNORE` swallows a duplicate key but not a foreign key: only
            // "no such account" reaches this point.
            .map_err(|_| StoreError::NoSuchUser {
                user: owner.to_string(),
            })?;
        tx.commit().map_err(|e| self.db(e))?;
        Ok(added > 0)
    }

    /// `false` means the number was not in the book to begin with.
    pub fn remove_contact(&self, owner: &UserId, phone: &Phone) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM contacts WHERE owner = ?1 AND phone = ?2",
            params![owner.as_str(), phone.as_str()],
        )
        .map(|changed| changed > 0)
        .map_err(|e| self.db(e))
    }

    /// The directory: whom `owner` sees and can call.
    ///
    /// Visibility is **mutual** — I added their number and they added mine.
    /// There is no one-way link: otherwise anyone who got hold of a number would
    /// end up in somebody's list without their consent. It follows that a person
    /// without a number of their own sees nobody and is seen by nobody: there is
    /// simply no number of theirs to add.
    pub fn mutual(&self, owner: &UserId) -> Result<Vec<(UserId, Phone)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(MUTUAL_SQL).map_err(|e| self.db(e))?;
        let rows = stmt
            .query_map(params![owner.as_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| self.db(e))?;

        let mut peers = Vec::new();
        for row in rows {
            let (id, phone) = row.map_err(|e| self.db(e))?;
            match UserId::new(id.clone()) {
                Ok(user) => peers.push((user, Phone(phone))),
                Err(msg) => tracing::error!(user = %id, %msg, "invalid login in the database"),
            }
        }
        Ok(peers)
    }

    /// The same rule for a single pair — the check before an `invite`. A separate
    /// query rather than a search in [`Store::mutual`]: that would pull the whole
    /// book out for a single "yes".
    pub fn sees(&self, from: &UserId, to: &UserId) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.query_row(SEES_SQL, params![from.as_str(), to.as_str()], |row| {
            row.get::<_, i64>(0)
        })
        .optional()
        .map(|found| found.is_some())
        .map_err(|e| self.db(e))
    }

    // ----------------------------------------------------------- push tokens

    /// Binds a push token to an account (§14).
    ///
    /// The token is the primary key, and re-registering **moves** it to the new
    /// account instead of creating a second row: otherwise, once another person
    /// signs in on the same phone, wake-ups would arrive for both, and one would
    /// learn about the other's calls.
    pub fn set_push_token(
        &self,
        user: &UserId,
        token: &str,
        platform: Platform,
    ) -> Result<(), StoreError> {
        let now = now_unix() as i64;
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| self.db(e))?;

        tx.execute(
            "INSERT INTO push_tokens (token, user_id, platform, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(token) DO UPDATE SET user_id = ?2, platform = ?3, updated_at = ?4",
            params![token, user.as_str(), platform.as_str(), now],
        )
        // The only constraint that can fire here is the foreign key: a conflict on
        // the token itself is handled above, in `ON CONFLICT`.
        .map_err(|_| StoreError::NoSuchUser {
            user: user.to_string(),
        })?;

        // Evicting the extras happens in the same transaction as the insert:
        // otherwise two concurrent registrations leave more than the cap allows.
        tx.execute(
            "DELETE FROM push_tokens
              WHERE user_id = ?1
                AND token NOT IN (
                    SELECT token FROM push_tokens WHERE user_id = ?1
                     ORDER BY updated_at DESC, token DESC LIMIT ?2
                )",
            params![user.as_str(), MAX_PUSH_TOKENS as i64],
        )
        .map_err(|e| self.db(e))?;

        tx.commit().map_err(|e| self.db(e))?;
        Ok(())
    }

    /// Removes the token on sign-out. `false` means no such token was listed under
    /// this account; for the endpoint that is not an error.
    ///
    /// The account in the condition is mandatory: otherwise somebody else's token
    /// could be removed by knowing it alone — a ready way to silence their phone.
    pub fn delete_push_token(&self, user: &UserId, token: &str) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM push_tokens WHERE user_id = ?1 AND token = ?2",
            params![user.as_str(), token],
        )
        .map(|changed| changed > 0)
        .map_err(|e| self.db(e))
    }

    /// Forget a token on FCM's own word (`UNREGISTERED`): the app was removed or
    /// reinstalled, and the token has no owner any more.
    pub fn forget_push_token(&self, token: &str) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.execute("DELETE FROM push_tokens WHERE token = ?1", params![token])
            .map(|changed| changed > 0)
            .map_err(|e| self.db(e))
    }

    /// Every device of a subscriber, freshest first: if the wake-up reaches only
    /// one, let it be the one used most recently.
    pub fn push_tokens(&self, user: &UserId) -> Result<Vec<String>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT token FROM push_tokens WHERE user_id = ?1
                  ORDER BY updated_at DESC, token DESC",
            )
            .map_err(|e| self.db(e))?;
        let rows = stmt
            .query_map(params![user.as_str()], |row| row.get::<_, String>(0))
            .map_err(|e| self.db(e))?;
        rows.map(|row| row.map_err(|e| self.db(e))).collect()
    }

    /// Is there anyone to wake. A separate query rather than the length of
    /// [`Store::push_tokens`]: this is asked on every `invite` to an offline
    /// subscriber, and only a yes/no answer is needed.
    pub fn has_push_tokens(&self, user: &UserId) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.query_row(
            "SELECT 1 FROM push_tokens WHERE user_id = ?1 LIMIT 1",
            params![user.as_str()],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map(|found| found.is_some())
        .map_err(|e| self.db(e))
    }

    // --------------------------------------------------- server-side secrets

    /// A secret the server keeps for itself, created on the first call and
    /// returned unchanged afterwards.
    ///
    /// The database is the one place that outlives a restart in **every**
    /// install. An env file is not: under docker the server writes it into the
    /// container's own filesystem, and the next `up -d` recreates the container
    /// and throws it away — with a new signing key, every issued token is void
    /// and everybody is signed out.
    ///
    /// A single upsert rather than a read followed by a write: two processes
    /// starting at once must end up with the same value, and `DO UPDATE` here
    /// keeps whatever is already stored and hands it back through `RETURNING`.
    pub fn secret_or_create(
        &self,
        key: &str,
        make: impl FnOnce() -> String,
    ) -> Result<String, StoreError> {
        let conn = self.lock();
        conn.query_row(
            "INSERT INTO server_secrets (key, value, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = value
             RETURNING value",
            params![key, make(), now_unix() as i64],
            |row| row.get::<_, String>(0),
        )
        .map_err(|e| self.db(e))
    }

    // ----------------------------------------------------------------- invites

    /// Returns **the token itself** — it is stored nowhere else, only its hash goes
    /// into the database. Not showing it to the administrator right away means
    /// losing the invite.
    pub fn create_invite(
        &self,
        by: &UserId,
        role: Role,
        ttl_secs: u64,
    ) -> Result<String, StoreError> {
        let conn = self.lock();
        // Refusing here is cheaper than issuing a link that would not be redeemed
        // anyway: an admin exists already, and there is exactly one.
        self.ensure_room_for_admin(&conn, role)?;

        let now = now_unix();
        let token = crate::secrets::generate();

        // We tidy the history while we are here: spent invites are not needed forever.
        conn.execute(
            "DELETE FROM invites
              WHERE (used_at IS NOT NULL AND used_at < ?1)
                 OR (used_at IS NULL AND expires_at < ?1)",
            params![now.saturating_sub(INVITE_HISTORY_SECS) as i64],
        )
        .map_err(|e| self.db(e))?;

        conn.execute(
            "INSERT INTO invites (id, role, created_at, expires_at, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                invite_id(&token),
                role.as_str(),
                now as i64,
                (now + ttl_secs) as i64,
                by.as_str(),
            ],
        )
        .map_err(|e| self.db(e))?;
        Ok(token)
    }

    pub fn invites(&self) -> Result<Vec<(String, InviteRecord)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT * FROM invites ORDER BY created_at DESC, id")
            .map_err(|e| self.db(e))?;
        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get("id")?;
                Ok((id, InviteRecord::from_row(row)?))
            })
            .map_err(|e| self.db(e))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| self.db(e))
    }

    /// Revocation by the short identifier from `invite list`.
    pub fn revoke_invite(&self, prefix: &str) -> Result<String, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT id FROM invites WHERE id LIKE ?1 || '%' LIMIT 2")
            .map_err(|e| self.db(e))?;
        let matching: Vec<String> = stmt
            .query_map(params![prefix], |row| row.get(0))
            .map_err(|e| self.db(e))?
            .collect::<rusqlite::Result<_>>()
            .map_err(|e| self.db(e))?;

        let id = match matching.as_slice() {
            [id] => id.clone(),
            [] => {
                return Err(StoreError::NoSuchInvite {
                    id: prefix.to_owned(),
                });
            }
            _ => {
                return Err(StoreError::AmbiguousInvite {
                    id: prefix.to_owned(),
                });
            }
        };
        conn.execute("UPDATE invites SET revoked = 1 WHERE id = ?1", params![id])
            .map_err(|e| self.db(e))?;
        Ok(id)
    }

    /// The state of an invite without redeeming it — so as to show the registration
    /// form or say right away that "the link is no longer valid".
    pub fn check_invite(&self, token: &str) -> Result<InviteRecord, StoreError> {
        let invite = {
            let conn = self.lock();
            load_invite(&conn, &invite_id(token)).map_err(|e| self.db(e))?
        };
        let invite = invite.ok_or(StoreError::NoSuchInvite { id: String::new() })?;
        invite.usable(now_unix())?;
        Ok(invite)
    }

    /// Registration by invite.
    ///
    /// The cheap checks run before argon2, and the write is a single transaction
    /// with a **repeated** invite check: two people who opened the same link at
    /// the same time must not both get registered.
    pub fn redeem_invite(
        &self,
        token: &str,
        login: UserId,
        password: &str,
    ) -> Result<Credentials, StoreError> {
        check_password(password)?;
        self.check_invite(token)?;
        if self.get(&login)?.is_some() {
            return Err(StoreError::AlreadyExists {
                user: login.to_string(),
            });
        }

        let hash = hash_password(password)?;
        let id = invite_id(token);
        let now = now_unix();

        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| self.db(e))?;
        let invite = load_invite(&tx, &id)
            .map_err(|e| self.db(e))?
            .ok_or(StoreError::NoSuchInvite { id: String::new() })?;
        invite.usable(now)?;
        // The invite could have been issued while no admin existed yet — if one
        // appeared by another route meanwhile, the `admin` role from the link is
        // no longer granted: there is still exactly one.
        self.ensure_room_for_admin(&tx, invite.role)?;

        insert_user(&tx, &login, &hash, invite.role).map_err(|err| self.on_insert(err, &login))?;
        tx.execute(
            "UPDATE invites SET used_at = ?2, used_by = ?3 WHERE id = ?1",
            params![id, now as i64, login.as_str()],
        )
        .map_err(|e| self.db(e))?;
        tx.commit().map_err(|e| self.db(e))?;

        Ok(Credentials {
            role: invite.role,
            password_version: 1,
        })
    }

    fn on_insert(&self, err: rusqlite::Error, user: &UserId) -> StoreError {
        if matches!(
            err.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        ) {
            return StoreError::AlreadyExists {
                user: user.to_string(),
            };
        }
        self.db(err)
    }
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    user_id          TEXT    PRIMARY KEY,
    password_hash    TEXT    NOT NULL,
    role             TEXT    NOT NULL,
    created_at       INTEGER NOT NULL,
    disabled         INTEGER NOT NULL DEFAULT 0,
    password_version INTEGER NOT NULL DEFAULT 1,
    phone            TEXT
);

-- A number belongs to one account: otherwise "call this number" would stop being
-- unambiguous, and somebody else's number would be a way to peek at contacts.
CREATE UNIQUE INDEX IF NOT EXISTS users_by_phone ON users (phone) WHERE phone IS NOT NULL;

-- Exactly one admin: the same trick as with the number. The explicit checks in
-- `add`/`set_role`/`create_invite`/`redeem_invite` give a clear error message;
-- the index is the guarantee against a race between processes, which no check in
-- code can close.
CREATE UNIQUE INDEX IF NOT EXISTS users_by_role ON users (role) WHERE role = 'admin';

-- The address book: whose numbers a person added. A number with no account behind
-- it yet is a perfectly normal record: the subscriber may register later, and the
-- link appears by itself.
CREATE TABLE IF NOT EXISTS contacts (
    owner      TEXT    NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    phone      TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (owner, phone)
);

CREATE INDEX IF NOT EXISTS contacts_by_phone ON contacts (phone);

CREATE TABLE IF NOT EXISTS invites (
    id         TEXT    PRIMARY KEY,
    role       TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_by TEXT    NOT NULL,
    used_at    INTEGER,
    used_by    TEXT,
    revoked    INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS invites_by_created ON invites (created_at DESC);

-- §14: where to send the wake-up when the subscriber is offline. The token is the
-- primary key: it belongs to the device, and one device runs one account at a
-- time. Once the account is deleted there is nobody left to wake.
CREATE TABLE IF NOT EXISTS push_tokens (
    token      TEXT    PRIMARY KEY,
    user_id    TEXT    NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    platform   TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS push_tokens_by_user ON push_tokens (user_id);

-- Secrets the server generated for itself because nobody set them. They belong
-- to no user and must survive a restart: with docker this file sits on the data
-- volume, while anything written next to the binary lives and dies with the
-- container.
CREATE TABLE IF NOT EXISTS server_secrets (
    key        TEXT    PRIMARY KEY,
    value      TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
"#;

/// Mutual contacts: I have their number, they have mine. One's own number is
/// substituted by a subquery, and when it is unset `= NULL` matches nothing —
/// an empty directory falls out on its own, with no separate branch.
const MUTUAL_SQL: &str = r#"
SELECT peer.user_id, peer.phone
  FROM users peer
  JOIN contacts mine   ON mine.owner = ?1        AND mine.phone = peer.phone
  JOIN contacts theirs ON theirs.owner = peer.user_id
                      AND theirs.phone = (SELECT phone FROM users WHERE user_id = ?1)
 WHERE peer.user_id <> ?1 AND peer.disabled = 0
 ORDER BY peer.user_id
"#;

/// The same rule for the pair `?1` → `?2`.
const SEES_SQL: &str = r#"
SELECT 1
  FROM users me, users peer
 WHERE me.user_id = ?1 AND peer.user_id = ?2 AND peer.disabled = 0
   AND EXISTS (SELECT 1 FROM contacts WHERE owner = me.user_id   AND phone = peer.phone)
   AND EXISTS (SELECT 1 FROM contacts WHERE owner = peer.user_id AND phone = me.phone)
"#;

fn insert_user(conn: &Connection, user: &UserId, hash: &str, role: Role) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO users (user_id, password_hash, role, created_at, disabled, password_version)
         VALUES (?1, ?2, ?3, ?4, 0, 1)",
        params![user.as_str(), hash, role.as_str(), now_unix() as i64],
    )?;
    Ok(())
}

fn load_invite(conn: &Connection, id: &str) -> rusqlite::Result<Option<InviteRecord>> {
    conn.query_row(
        "SELECT * FROM invites WHERE id = ?1",
        params![id],
        InviteRecord::from_row,
    )
    .optional()
}

fn expect_one(changed: usize, user: &UserId) -> Result<(), StoreError> {
    if changed == 0 {
        Err(StoreError::NoSuchUser {
            user: user.to_string(),
        })
    } else {
        Ok(())
    }
}

// ------------------------------------------------------------------ passwords

pub fn hash_password(password: &str) -> Result<String, StoreError> {
    check_password(password)?;
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|err| StoreError::Hash(err.to_string()))
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(err) => {
            tracing::error!(%err, "stored password hash is malformed");
            false
        }
    }
}

pub fn check_password(password: &str) -> Result<(), StoreError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(StoreError::WeakPassword {
            msg: format!("at least {MIN_PASSWORD_LEN} characters"),
        });
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(StoreError::WeakPassword {
            msg: format!("at most {MAX_PASSWORD_LEN} bytes"),
        });
    }
    Ok(())
}

/// A dummy hash to even out the response time for an unknown login.
fn decoy_hash() -> &'static str {
    static DECOY: OnceLock<String> = OnceLock::new();
    DECOY.get_or_init(|| {
        hash_password("decoy-password-for-constant-time-login")
            .expect("the decoy password satisfies the policy")
    })
}

// ---------------------------------------------------------------- housekeeping

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Creates an empty file with mode 0600 before SQLite opens it.
fn create_private_file(path: &Path) -> Result<(), StoreError> {
    let io = |source| StoreError::Io {
        path: path.display().to_string(),
        source,
    };
    std::fs::File::create(path).map_err(io)?;
    restrict_permissions(path)
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|source| {
        StoreError::Io {
            path: path.display().to_string(),
            source,
        }
    })
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(test)]
mod tests;
