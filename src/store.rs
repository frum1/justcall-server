//! Хранилище пользователей и приглашений поверх SQLite.
//!
//! Почему БД, а не файл: писателей двое — `justcallctl` и сам сервер
//! (регистрация по приглашению). На JSON это требовало межпроцессной
//! блокировки, перечитывания по mtime и версии формата внутри самого файла;
//! любое расхождение версий превращалось в «файл изменился, но прочитать его
//! я не могу». SQLite снимает это разом: транзакции вместо блокировок, общее
//! состояние вместо кешей, `PRAGMA user_version` вместо самодельного поля.
//!
//! Одно соединение под мьютексом, а не пул: запросы здесь микросекундные
//! (десятки пользователей), и единственная дорогая операция — argon2 —
//! выполняется **вне** блокировки, специально.
//!
//! Пароли в открытом виде не хранятся и не логируются нигде.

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

/// Минимальная длина пароля. Верхняя граница — чтобы argon2 не считал вечность
/// на подсунутом мегабайте.
pub const MIN_PASSWORD_LEN: usize = 8;
pub const MAX_PASSWORD_LEN: usize = 256;

/// Сколько номеров помещается в записную книжку одного человека. Ограничение
/// не про место в базе, а про то, чтобы книжку нельзя было использовать как
/// перебор: каждый номер — это заявка на связь с кем-то ещё.
pub const MAX_CONTACTS: usize = 1000;

/// Сколько устройств одной учётки сервер согласен будить. Ограничение не про
/// место в базе: FCM-токен живёт долго, переустановки и смены прошивки
/// оставляют за собой мёртвые записи, и без предела список растёт вечно.
/// Лишние вытесняются по давности обновления.
pub const MAX_PUSH_TOKENS: usize = 10;

/// Потолок длины push-токена. Реальный токен FCM — около 160–300 символов;
/// запас взят с большим избытком, чтобы не переписывать константу за Google.
pub const MAX_PUSH_TOKEN_LEN: usize = 4096;

/// Отработавшие приглашения хранятся ради истории, но не вечно.
const INVITE_HISTORY_SECS: u64 = 30 * 24 * 3600;

/// Версия схемы в `PRAGMA user_version`. Растёт при каждой миграции.
const SCHEMA_VERSION: i32 = 4;

/// Сколько ждать, если базу держит другой процесс.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Может звонить. Ничего больше.
    User,
    /// Плюс доступ к `/admin/*`.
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
            // Роль вне словаря — порча данных; безопаснее понизить права,
            // чем выдать чужие.
            _ => Role::User,
        }
    }
}

// ------------------------------------------------------------------ платформа

/// Откуда пришёл push-токен. Сервер эту величину не толкует — она нужна
/// администратору при разборе «почему до этого телефона не доходит будильник»
/// и оставляет место для APNs, если он когда-нибудь появится.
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

// ---------------------------------------------------------------------- номер

/// Сколько цифр считается номером. Границы широкие намеренно: E.164 разрешает
/// до 15 цифр, но за ним бывают внутренние и служебные номера.
pub const MIN_PHONE_DIGITS: usize = 5;
pub const MAX_PHONE_DIGITS: usize = 20;

/// Номер телефона — то, по чему абоненты находят друг друга.
///
/// Владение номером **не проверяется**: ни звонка, ни SMS, ни кода. Номер —
/// это общий секрет двух знакомых людей, а не удостоверение личности, и вся
/// схема держится на том, что обе стороны вписали номера друг друга.
///
/// Канонический вид — только цифры: `+7 (900) 123-45-67` и `79001234567` —
/// один и тот же номер, иначе видимость зависела бы от того, кто как
/// расставил скобки. Ведущий `+` тоже отбрасывается: он ничего не различает,
/// а промахнуться мимо контакта из-за него легко.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Phone(String);

impl Phone {
    pub fn new(raw: &str) -> Result<Phone, String> {
        // Разделители — дело вкуса пишущего; буквы в номере означают, что
        // человек ввёл не номер, и молча выкидывать их нельзя.
        if let Some(bad) = raw
            .chars()
            .find(|c| !c.is_ascii_digit() && !" +-()".contains(*c))
        {
            return Err(format!("недопустимый символ {bad:?}"));
        }
        let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
        if digits.len() < MIN_PHONE_DIGITS || digits.len() > MAX_PHONE_DIGITS {
            return Err(format!(
                "цифр в номере должно быть {MIN_PHONE_DIGITS}..={MAX_PHONE_DIGITS}"
            ));
        }
        Ok(Phone(digits))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Phone {
    /// Через `pad` — ради `{:<16}` в табличном выводе `justcallctl`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub password_hash: String,
    pub role: Role,
    /// Unix-время создания, секунды.
    pub created_at: u64,
    /// Заблокированный пользователь не входит и не подключается.
    pub disabled: bool,
    /// Свой номер; `None` — не задан, и тогда абонента не видит никто.
    pub phone: Option<Phone>,
    /// Растёт при каждой смене пароля и попадает в токен. Токен с чужой
    /// версией отвергается — иначе смена утёкшего пароля ничего не давала бы
    /// до конца срока жизни токена.
    ///
    /// Счётчик, а не отметка времени: у `iat` в JWT разрешение в одну секунду,
    /// и токен, выданный в ту же секунду, что и смена пароля, проскакивал бы.
    pub password_version: u64,
}

impl UserRecord {
    fn from_row(row: &Row) -> rusqlite::Result<UserRecord> {
        Ok(UserRecord {
            password_hash: row.get("password_hash")?,
            role: Role::parse(&row.get::<_, String>("role")?),
            created_at: row.get::<_, i64>("created_at")? as u64,
            disabled: row.get::<_, i64>("disabled")? != 0,
            // В базе номер уже канонический — проверять его заново незачем.
            phone: row.get::<_, Option<String>>("phone")?.map(Phone),
            password_version: row.get::<_, i64>("password_version")? as u64,
        })
    }
}

/// Всё, что нужно для выдачи токена после успешной проверки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Credentials {
    pub role: Role,
    pub password_version: u64,
}

/// Результат проверки пароля. Различать причины наружу нельзя (перечисление
/// пользователей), но логировать и обрабатывать внутри — нужно.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok(Credentials),
    BadCredentials,
    Disabled,
}

/// Приглашение — одноразовая ссылка, по которой человек заводит себе учётку.
///
/// В базе лежит SHA-256 от токена: утечка базы не даёт готовых ссылок.
/// Argon2 здесь не нужен и вреден — токен и так 256 бит энтропии, а медленный
/// хеш на публичной ручке стал бы вектором отказа в обслуживании.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteRecord {
    /// Роль, которую получит зарегистрировавшийся.
    pub role: Role,
    pub created_at: u64,
    pub expires_at: u64,
    /// Кто выпустил — для разбора «откуда взялся этот пользователь».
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

    /// Причина отказа для клиента; `Ok(())` — приглашением можно воспользоваться.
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
            InviteState::Active => "активно",
            InviteState::Used => "использовано",
            InviteState::Revoked => "отозвано",
            InviteState::Expired => "истекло",
        }
    }
}

/// Хеш токена — он же первичный ключ и идентификатор приглашения.
pub fn invite_id(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Короткая форма для вывода и для `invite revoke`.
pub fn short_id(id: &str) -> &str {
    &id[..12.min(id.len())]
}

// ---------------------------------------------------------------------- Store

/// Хранилище. Один и тот же тип у сервера и у `justcallctl`: с общей базой
/// делить их на «читающее» и «пишущее» больше незачем.
#[derive(Debug)]
pub struct Store {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Store {
    /// Открывает базу, при необходимости создаёт её и переносит данные из
    /// старого `users.json`, если тот лежит рядом.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        let fresh = !path.exists();
        if fresh {
            // Права выставляем до того, как в файле появятся хеши: журналы
            // `-wal`/`-shm` SQLite создаёт с правами основного файла.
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

    /// База в памяти — для тестов и только для них.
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

    /// Режим работы и схема. WAL — чтобы читатель не блокировал писателя:
    /// сервер читает на каждом подключении, а `justcallctl` пишет когда угодно.
    fn prepare(&self) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.busy_timeout(BUSY_TIMEOUT).map_err(|e| self.db(e))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| self.db(e))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| self.db(e))?;
        // Настройка соединения, а не базы: без неё `ON DELETE CASCADE`
        // у контактов — просто комментарий, и удалённый пользователь оставит
        // за собой записную книжку.
        conn.pragma_update(None, "foreign_keys", true)
            .map_err(|e| self.db(e))?;

        let version: i32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| self.db(e))?;
        // База из будущего: продолжать нельзя, схему мы не понимаем.
        if version > SCHEMA_VERSION {
            return Err(StoreError::Version {
                path: self.path.display().to_string(),
                found: version as u32,
                expected: SCHEMA_VERSION as u32,
            });
        }
        if version < SCHEMA_VERSION {
            // Миграции идут до SCHEMA и по одной на версию: `IF NOT EXISTS`
            // заводит то, чего нет совсем, но уже существующей таблице
            // колонку не добавляет, а индекс по ней требует её на месте.
            if version == 1 {
                conn.execute("ALTER TABLE users ADD COLUMN phone TEXT", [])
                    .map_err(|e| self.db(e))?;
            }
            if (1..3).contains(&version) {
                // version 0 — таблицы users ещё нет вовсе, считать в ней
                // нечего. version 1..=2 — она уже есть, и до этой версии
                // админов могло быть сколько угодно; индекс ниже такую базу
                // не примет и уронит запуск посреди миграции — лучше отказать
                // сразу, ясным текстом и до записи в схему.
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
            conn.execute_batch(SCHEMA).map_err(|e| self.db(e))?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(|e| self.db(e))?;
        }
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().expect("store connection mutex")
    }

    /// Занятая база — не поломка, а повод повторить запрос: наверху это
    /// превращается в 503, а не в 500.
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

    // ------------------------------------------------------------ пользователи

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
                // Строка, которой не должно было появиться: не роняем весь
                // список из-за одной битой записи, но говорим о ней громко.
                Err(msg) => tracing::error!(user = %id, %msg, "invalid login in the database"),
            }
        }
        Ok(users)
    }

    pub fn add(&self, user: UserId, password: &str, role: Role) -> Result<(), StoreError> {
        // Хеширование — до захвата соединения: держать базу занятой десятки
        // миллисекунд незачем.
        let hash = hash_password(password)?;
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| self.db(e))?;
        self.ensure_room_for_admin(&tx, role)?;
        insert_user(&tx, &user, &hash, role).map_err(|err| self.on_insert(err, &user))?;
        tx.commit().map_err(|e| self.db(e))
    }

    /// Отказывает, если `role` — `admin`, а он уже есть: их ровно один, и
    /// он главный.
    ///
    /// Явная проверка нужна там, где пишется новая строка (`add`,
    /// `redeem_invite`): конфликт по partial unique index [`users_by_role`]
    /// там неотличим от конфликта по занятому логину без разбора текста
    /// ошибки SQLite, а на это полагаться не стоит. `set_role` меняет только
    /// роль уже существующей строки, поэтому там конфликт однозначен, и
    /// проверка не нужна — см. отлов `ConstraintViolation` там же.
    ///
    /// Сам индекс остаётся страховкой на гонку между этой проверкой и
    /// записью в обоих случаях.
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

    /// Меняет роль. Понижение всегда проходит; повышение до `admin` —
    /// только если это тот же самый администратор (переназначение той же
    /// роли — не второй админ) или админа пока нет вовсе: их ровно один.
    /// Строка одна и та же, так что конфликт по [`users_by_role`]
    /// однозначен — ни с чем, кроме второго админа, спутать нельзя.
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

    /// Считает argon2 **вне** блокировки: проверка пароля занимает десятки
    /// миллисекунд, и держать на ней соединение — значит выстроить в очередь
    /// вообще все запросы к базе.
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
                // Пароль проверяется и у заблокированного: иначе по времени
                // ответа видно, что такая учётная запись существует.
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
                // Считаем «вхолостую», чтобы по времени ответа нельзя было
                // отличить несуществующего пользователя от неверного пароля.
                let _ = verify_password(decoy_hash(), password);
                Verdict::BadCredentials
            }
        }
    }

    // ------------------------------------------------------- номера и контакты

    /// Ставит или снимает собственный номер. `None` — снять: человек тут же
    /// пропадает из справочника у всех, кто его добавил.
    pub fn set_phone(&self, user: &UserId, phone: Option<&Phone>) -> Result<(), StoreError> {
        let conn = self.lock();
        let changed = conn
            .execute(
                "UPDATE users SET phone = ?2 WHERE user_id = ?1",
                params![user.as_str(), phone.map(Phone::as_str)],
            )
            .map_err(|err| match err.sqlite_error_code() {
                // Чей это номер — не говорим: иначе по занятости номера можно
                // проверять, зарегистрирован ли человек.
                Some(rusqlite::ErrorCode::ConstraintViolation) => StoreError::PhoneTaken,
                _ => self.db(err),
            })?;
        expect_one(changed, user)
    }

    /// Записная книжка целиком, в порядке добавления.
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

    /// `false` — такой номер в книжке уже был. Повтор не ошибка: клиент может
    /// добавлять номер из адресной книги телефона, не сверяясь со списком.
    pub fn add_contact(&self, owner: &UserId, phone: &Phone) -> Result<bool, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|e| self.db(e))?;

        // Считаем в той же транзакции, что и вставляем: иначе два
        // одновременных запроса пролезут мимо предела.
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
            // `OR IGNORE` гасит повтор ключа, но не внешний ключ: сюда
            // доходит только «такой учётки нет».
            .map_err(|_| StoreError::NoSuchUser {
                user: owner.to_string(),
            })?;
        tx.commit().map_err(|e| self.db(e))?;
        Ok(added > 0)
    }

    /// `false` — такого номера в книжке и не было.
    pub fn remove_contact(&self, owner: &UserId, phone: &Phone) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM contacts WHERE owner = ?1 AND phone = ?2",
            params![owner.as_str(), phone.as_str()],
        )
        .map(|changed| changed > 0)
        .map_err(|e| self.db(e))
    }

    /// Справочник: кого `owner` видит и кому может звонить.
    ///
    /// Видимость **взаимная** — я добавил его номер, и он добавил мой.
    /// Односторонней связи не бывает: иначе любой, кто где-то раздобыл номер,
    /// попадал бы в чужой список без согласия хозяина. Из этого же следует,
    /// что человек без собственного номера не виден никому и не видит никого:
    /// добавить его номер попросту некому.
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

    /// То же правило для одной пары — проверка перед `invite`. Отдельным
    /// запросом, а не поиском в [`Store::mutual`]: он бы вытащил всю книжку
    /// ради одного «да».
    pub fn sees(&self, from: &UserId, to: &UserId) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.query_row(SEES_SQL, params![from.as_str(), to.as_str()], |row| {
            row.get::<_, i64>(0)
        })
        .optional()
        .map(|found| found.is_some())
        .map_err(|e| self.db(e))
    }

    // ----------------------------------------------------------- push-токены

    /// Привязывает push-токен к учётной записи (§14).
    ///
    /// Токен — первичный ключ, и повторная регистрация **переносит** его на
    /// новую учётку, а не заводит вторую строку: иначе после входа другого
    /// человека на том же телефоне будильники приходили бы обоим, и один
    /// узнавал бы о звонках другого.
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
        // Единственное ограничение, которое здесь может сработать, — внешний
        // ключ: конфликт по самому токену разбирается выше, в `ON CONFLICT`.
        .map_err(|_| StoreError::NoSuchUser {
            user: user.to_string(),
        })?;

        // Вытеснение лишних — в той же транзакции, что и вставка: иначе две
        // одновременные регистрации оставят за пределом больше, чем нужно.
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

    /// Снимает токен при выходе из учётной записи. `false` — такого токена за
    /// этой учёткой не числилось; для ручки это не ошибка.
    ///
    /// Учётка в условии обязательна: иначе чужой токен снимался бы по одному
    /// его знанию, а это готовый способ заглушить чужой телефон.
    pub fn delete_push_token(&self, user: &UserId, token: &str) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM push_tokens WHERE user_id = ?1 AND token = ?2",
            params![user.as_str(), token],
        )
        .map(|changed| changed > 0)
        .map_err(|e| self.db(e))
    }

    /// Забыть токен по слову самого FCM (`UNREGISTERED`): приложение снесли
    /// или переустановили, и владельца у токена больше нет.
    pub fn forget_push_token(&self, token: &str) -> Result<bool, StoreError> {
        let conn = self.lock();
        conn.execute("DELETE FROM push_tokens WHERE token = ?1", params![token])
            .map(|changed| changed > 0)
            .map_err(|e| self.db(e))
    }

    /// Все устройства абонента, свежие сверху: если будильник дойдёт только до
    /// одного, пусть это будет тот, которым пользовались последним.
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

    /// Есть ли кого будить. Отдельным запросом, а не длиной [`Store::push_tokens`]:
    /// это спрашивают на каждом `invite` офлайн-абоненту, а нужен только ответ
    /// «да/нет».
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

    // ------------------------------------------------------------ приглашения

    /// Возвращает **сам токен** — он больше нигде не сохраняется, в базу
    /// уходит только его хеш. Не показать его администратору сразу означает
    /// потерять приглашение.
    pub fn create_invite(
        &self,
        by: &UserId,
        role: Role,
        ttl_secs: u64,
    ) -> Result<String, StoreError> {
        let conn = self.lock();
        // Отказать здесь дешевле, чем выпустить ссылку, которая всё равно
        // не погасится на редемпшене: админ уже есть, и он ровно один.
        self.ensure_room_for_admin(&conn, role)?;

        let now = now_unix();
        let token = crate::secrets::generate();

        // Заодно подчищаем историю: отработавшие приглашения не нужны вечно.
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

    /// Отзыв по короткому идентификатору из `invite list`.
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

    /// Состояние приглашения без его погашения — чтобы показать форму
    /// регистрации или сразу сказать «ссылка больше не действует».
    pub fn check_invite(&self, token: &str) -> Result<InviteRecord, StoreError> {
        let invite = {
            let conn = self.lock();
            load_invite(&conn, &invite_id(token)).map_err(|e| self.db(e))?
        };
        let invite = invite.ok_or(StoreError::NoSuchInvite { id: String::new() })?;
        invite.usable(now_unix())?;
        Ok(invite)
    }

    /// Регистрация по приглашению.
    ///
    /// Дешёвые проверки идут до argon2, а запись — одной транзакцией с
    /// **повторной** проверкой приглашения: двое, открывших одну ссылку
    /// одновременно, не должны зарегистрироваться оба.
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
        // Приглашение могли выпустить, пока админ ещё не появился — если он
        // тем временем завёлся другим путём, роль `admin` из ссылки больше
        // не выдаём: их всё ещё ровно один.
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

-- Номер принадлежит одной учётке: иначе «позвонить по номеру» перестало бы
-- быть однозначным, а чужой номер работал бы как способ подсмотреть контакты.
CREATE UNIQUE INDEX IF NOT EXISTS users_by_phone ON users (phone) WHERE phone IS NOT NULL;

-- Админ ровно один: тот же приём, что и с номером. Явные проверки в
-- `add`/`set_role`/`create_invite`/`redeem_invite` дают внятное сообщение
-- об ошибке; индекс — гарантия на случай гонки между процессами, которую
-- проверкой из кода не закрыть.
CREATE UNIQUE INDEX IF NOT EXISTS users_by_role ON users (role) WHERE role = 'admin';

-- Записная книжка: чьи номера человек к себе добавил. Номер, за которым ещё
-- нет учётки, — тоже нормальная запись: абонент может зарегистрироваться
-- позже, и связь появится сама.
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

-- §14: куда слать будильник, когда абонент офлайн. Токен — первичный ключ:
-- он принадлежит устройству, и на одном устройстве в один момент времени
-- работает одна учётная запись. Учётку удалили — будить больше некого.
CREATE TABLE IF NOT EXISTS push_tokens (
    token      TEXT    PRIMARY KEY,
    user_id    TEXT    NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    platform   TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS push_tokens_by_user ON push_tokens (user_id);
"#;

/// Взаимные контакты: у меня есть его номер, у него — мой. Свой номер
/// подставляется подзапросом, и если он не задан, `= NULL` не совпадёт
/// ни с чем — пустой справочник получается сам, без отдельной ветки.
const MUTUAL_SQL: &str = r#"
SELECT peer.user_id, peer.phone
  FROM users peer
  JOIN contacts mine   ON mine.owner = ?1        AND mine.phone = peer.phone
  JOIN contacts theirs ON theirs.owner = peer.user_id
                      AND theirs.phone = (SELECT phone FROM users WHERE user_id = ?1)
 WHERE peer.user_id <> ?1 AND peer.disabled = 0
 ORDER BY peer.user_id
"#;

/// То же правило для пары `?1` → `?2`.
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

// --------------------------------------------------------------------- пароли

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

/// Хеш-пустышка для выравнивания времени ответа на неизвестный логин.
fn decoy_hash() -> &'static str {
    static DECOY: OnceLock<String> = OnceLock::new();
    DECOY.get_or_init(|| {
        hash_password("decoy-password-for-constant-time-login")
            .expect("the decoy password satisfies the policy")
    })
}

// ------------------------------------------------------------------ служебное

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Создаёт пустой файл с правами 0600 до того, как SQLite его откроет.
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
