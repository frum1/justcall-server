//! Секреты, которых не задали: генерация при первом запуске.
//!
//! Требовать придумать `JWT_SECRET` только чтобы поднять сервер — плохой обмен:
//! на практике это кончается копипастой из примера, то есть общеизвестным
//! ключом. Поэтому недостающий секрет генерируется сам.
//!
//! Секрет при этом **дописывается в env-файл**, а не живёт в памяти процесса.
//! Иначе каждый перезапуск менял бы ключ подписи и обесценивал все выданные
//! токены, а сгенерированный `TURN_SECRET` вообще неоткуда было бы взять,
//! чтобы прописать его в coturn.
//!
//! Сами значения не логируются никогда (§8, §13) — только факт генерации.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

// Источник случайности берём из зависимости argon2: тянуть ради 32 байт
// отдельный крейт незачем.
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// 256 бит: норма и для HS256, и для `static-auth-secret` coturn.
const SECRET_BYTES: usize = 32;

/// Криптостойкий секрет в виде строки, пригодной для env-файла.
pub fn generate() -> String {
    let mut buf = [0u8; SECRET_BYTES];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Сообщает о сгенерированных секретах и пытается их сохранить.
///
/// Неудача сохранения — не повод не стартовать: сервер работоспособен, просто
/// секрет живёт до перезапуска. Об этом говорится прямо.
pub fn announce_and_persist(env_file: Option<&Path>, generated: &[(&'static str, String)]) {
    for (key, _) in generated {
        match *key {
            "TURN_SECRET" => tracing::warn!(
                "TURN_SECRET не задан — сгенерирован. Пропишите то же значение \
                 в turnserver.conf (static-auth-secret), иначе coturn отвергнет \
                 креды и запасной путь для медиа работать не будет"
            ),
            "JWT_SECRET" => tracing::warn!("JWT_SECRET не задан — сгенерирован"),
            other => tracing::warn!(key = other, "секрет не задан — сгенерирован"),
        }
    }

    let Some(path) = env_file else {
        // dotenvy не нашёл файла и не сказал, где его искать.
        tracing::error!(
            "сгенерированные секреты негде сохранить: env-файл не найден. \
             Задайте их через окружение, иначе после перезапуска все выданные \
             токены станут недействительными"
        );
        return;
    };

    match persist(path, generated) {
        Ok(()) => tracing::info!(
            path = %path.display(),
            keys = generated.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", "),
            "сгенерированные секреты записаны"
        ),
        Err(err) => tracing::error!(
            path = %path.display(), %err,
            "не удалось сохранить сгенерированные секреты: после перезапуска \
             ключ подписи сменится и все выданные токены станут недействительными"
        ),
    }
}

/// Дописывает `KEY=value` в конец env-файла, создавая его при необходимости.
pub fn persist(env_file: &Path, entries: &[(&'static str, String)]) -> io::Result<()> {
    let existing = fs::read(env_file);
    let is_new = existing.is_err();
    // Файл без завершающего перевода строки склеил бы наш ключ с чужой строкой.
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
    file.write_all("\n# Сгенерировано автоматически при первом запуске.\n".as_bytes())?;
    for (key, value) in entries {
        writeln!(file, "{key}={value}")?;
    }
    file.sync_all()?;

    // Права ужимаем только у файла, который создали сами: у чужого это решение
    // владельца, а не наше.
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
