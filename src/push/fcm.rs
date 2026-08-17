//! §14: будильник через Firebase Cloud Messaging (HTTP v1).
//!
//! Готового «токена FCM» не существует: v1 принимает только OAuth-токен
//! Google, живущий час. Поэтому в `.env` лежит сервисный аккаунт, а сервер сам
//! подписывает им JWT, меняет его на access-токен и держит в памяти до
//! истечения срока. Ни ключ, ни access-токен в логи не попадают.
//!
//! Весь HTTP здесь синхронный (`ureq`, как в `justcallctl`), поэтому каждый
//! запрос уходит в блокирующий пул: на рабочем потоке рантайма ожидание
//! ответа от Google останавливало бы чужие звонки.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::auth::UserId;
use crate::config::{FCM_HTTP_TIMEOUT, FcmConfig, OAUTH_TOKEN_SLACK};
use crate::proto::CallId;
use crate::push::{PushError, PushSender};
use crate::store::Store;

const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Срок жизни подписанного нами JWT. Час — потолок, который принимает Google.
const ASSERTION_TTL_SECS: u64 = 3600;

/// Сколько FCM держит сообщение, если телефон недоступен. Будильник, опоздавший
/// на минуту, уже никого не зовёт — он только зря будит экран.
const MESSAGE_TTL: &str = "45s";

/// Сколько символов чужого ответа попадает в лог. Полный текст ошибки Google
/// бывает многострочным, а разобраться хватает и начала.
const ERROR_EXCERPT: usize = 300;

pub struct FcmPush {
    project_id: String,
    client_email: String,
    /// Разобранный ключ сервисного аккаунта. `EncodingKey` не отдаёт своё
    /// содержимое обратно и не умеет `Debug` — ровно то, что нужно секрету.
    key: EncodingKey,
    users: Arc<Store>,
    agent: ureq::Agent,
    access: Mutex<Option<Cached>>,
}

#[derive(Clone)]
struct Cached {
    token: String,
    /// Момент, начиная с которого токен считается негодным (с запасом
    /// [`OAUTH_TOKEN_SLACK`]).
    expires: Instant,
}

impl FcmPush {
    /// Ключ разбирается здесь, при старте сервера: испорченный PEM должен
    /// ронять запуск с внятным сообщением, а не всплывать первым же
    /// несостоявшимся звонком.
    pub fn new(cfg: &FcmConfig, users: Arc<Store>) -> Result<FcmPush, PushError> {
        let key = EncodingKey::from_rsa_pem(cfg.private_key.as_bytes()).map_err(|err| {
            PushError(format!(
                "FCM_PRIVATE_KEY не разбирается как PEM закрытого ключа RSA: {err}"
            ))
        })?;

        // Ошибки HTTP разбираем сами: `ureq` по умолчанию превращает 4xx в
        // `Error::StatusCode` и выбрасывает тело, а в теле как раз и написано,
        // что токен устройства протух.
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(FCM_HTTP_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .new_agent();

        Ok(FcmPush {
            project_id: cfg.project_id.clone(),
            client_email: cfg.client_email.clone(),
            key,
            users,
            agent,
            access: Mutex::new(None),
        })
    }

    /// Действующий access-токен. `stale` — тот, который только что отвергли:
    /// если в кеше уже лежит другой, значит его успел обновить кто-то ещё, и
    /// второй раз ходить к Google незачем.
    async fn access_token(&self, stale: Option<&str>) -> Result<String, PushError> {
        let mut cached = self.access.lock().await;

        if let Some(current) = cached.as_ref() {
            let usable = current.expires > Instant::now();
            let rejected = stale == Some(current.token.as_str());
            if usable && !rejected {
                return Ok(current.token.clone());
            }
        }

        // Мьютекс держится через обмен намеренно: десяток одновременных
        // звонков не должен превращаться в десяток запросов к Google.
        let fresh = self.mint().await?;
        *cached = Some(fresh.clone());
        Ok(fresh.token)
    }

    /// Подписать JWT и обменять его на access-токен.
    async fn mint(&self) -> Result<Cached, PushError> {
        let assertion = self.assertion(now_unix())?;
        let agent = self.agent.clone();

        let granted: Granted = tokio::task::spawn_blocking(move || {
            let mut response = agent
                .post(TOKEN_URL)
                .send_form([
                    ("grant_type", GRANT_TYPE),
                    ("assertion", assertion.as_str()),
                ])
                .map_err(|err| PushError(format!("{TOKEN_URL}: {err}")))?;

            let status = response.status().as_u16();
            let body = response.body_mut();
            if status != 200 {
                let text = body.read_to_string().unwrap_or_default();
                // Тело ответа Google не содержит наших секретов — только
                // описание, чем ему не угодил сервисный аккаунт.
                return Err(PushError(format!(
                    "{TOKEN_URL}: HTTP {status}: {}",
                    excerpt(&text)
                )));
            }
            body.read_json::<Granted>()
                .map_err(|err| PushError(format!("не разобрать ответ {TOKEN_URL}: {err}")))
        })
        .await
        .map_err(|err| PushError(format!("oauth task failed: {err}")))??;

        tracing::debug!(
            expires_in = granted.expires_in,
            "minted an FCM access token"
        );
        Ok(Cached {
            token: granted.access_token,
            expires: Instant::now() + Duration::from_secs(granted.expires_in)
                - OAUTH_TOKEN_SLACK.min(Duration::from_secs(granted.expires_in)),
        })
    }

    /// Утверждение для jwt-bearer: им сервер доказывает Google, что он и есть
    /// сервисный аккаунт. Вынесено отдельно ради теста — сеть здесь не нужна.
    fn assertion(&self, now: u64) -> Result<String, PushError> {
        let claims = Assertion {
            iss: &self.client_email,
            scope: SCOPE,
            aud: TOKEN_URL,
            iat: now,
            exp: now + ASSERTION_TTL_SECS,
        };
        encode(&Header::new(Algorithm::RS256), &claims, &self.key)
            .map_err(|err| PushError(format!("не подписать утверждение для OAuth: {err}")))
    }

    /// Одно сообщение одному устройству.
    async fn deliver(
        &self,
        access: &str,
        device: &str,
        call_id: CallId,
        from: &UserId,
    ) -> Result<Delivery, PushError> {
        let url = format!(
            "https://fcm.googleapis.com/v1/projects/{}/messages:send",
            self.project_id
        );
        // Только `data`, без `notification`: входящий звонок рисует само
        // приложение (полноэкранный вызов), а не системная шторка.
        let message = serde_json::json!({
            "message": {
                "token": device,
                "android": { "priority": "HIGH", "ttl": MESSAGE_TTL },
                "data": {
                    "type": "call",
                    "callId": call_id.to_string(),
                    "from": from.as_str(),
                },
            }
        });

        let agent = self.agent.clone();
        let authorization = format!("Bearer {access}");

        tokio::task::spawn_blocking(move || {
            let mut response = agent
                .post(&url)
                .header("Authorization", authorization)
                .send_json(&message)
                .map_err(|err| PushError(format!("{url}: {err}")))?;

            let status = response.status().as_u16();
            if status == 200 {
                return Ok(Delivery::Sent);
            }

            let text = response.body_mut().read_to_string().unwrap_or_default();
            match status {
                // Токен устройства протух: приложение снесли, переустановили
                // или FCM выдал ему новый. Такой токен только зря занимает
                // место — забываем.
                404 => Ok(Delivery::Gone),
                400 if text.contains("INVALID_ARGUMENT") => Ok(Delivery::Gone),
                401 | 403 => Ok(Delivery::Unauthorized),
                _ => Err(PushError(format!("HTTP {status}: {}", excerpt(&text)))),
            }
        })
        .await
        .map_err(|err| PushError(format!("fcm task failed: {err}")))?
    }

    async fn tokens(&self, user: &UserId) -> Result<Vec<String>, PushError> {
        let store = Arc::clone(&self.users);
        let user = user.clone();
        tokio::task::spawn_blocking(move || store.push_tokens(&user))
            .await
            .map_err(|err| PushError(format!("store task failed: {err}")))?
            .map_err(|err| PushError(err.to_string()))
    }

    async fn forget(&self, device: String) {
        let store = Arc::clone(&self.users);
        let outcome = tokio::task::spawn_blocking(move || store.forget_push_token(&device)).await;
        if let Ok(Err(err)) = outcome {
            tracing::warn!(%err, "cannot forget a dead push token");
        }
    }
}

#[async_trait]
impl PushSender for FcmPush {
    async fn wake(&self, user: &UserId, call_id: CallId, from: &UserId) -> Result<(), PushError> {
        let devices = self.tokens(user).await?;
        if devices.is_empty() {
            // Штатный случай: абонент выбрал режим постоянного соединения.
            tracing::debug!(%user, %call_id, "no push tokens, nothing to wake");
            return Ok(());
        }

        let mut access = self.access_token(None).await?;
        let mut delivered = 0usize;

        for device in devices {
            let mut outcome = self.deliver(&access, &device, call_id, from).await;

            // Токен Google мог протухнуть раньше срока (например, ключ
            // отозвали и выдали заново). Одна попытка обновиться — и хватит:
            // второй отказ означает, что дело не в сроке.
            if let Ok(Delivery::Unauthorized) = outcome {
                tracing::info!("FCM rejected the access token, minting a new one");
                access = self.access_token(Some(&access)).await?;
                outcome = self.deliver(&access, &device, call_id, from).await;
            }

            match outcome {
                Ok(Delivery::Sent) => delivered += 1,
                Ok(Delivery::Gone) => {
                    tracing::info!(%user, "push token is no longer registered, dropping it");
                    self.forget(device).await;
                }
                Ok(Delivery::Unauthorized) => {
                    return Err(PushError("FCM rejected the access token twice".into()));
                }
                // Одно упавшее устройство не повод бросать остальные: у
                // человека может быть и телефон, и планшет.
                Err(err) => tracing::warn!(%user, %err, "push to a device failed"),
            }
        }

        if delivered == 0 {
            return Err(PushError("no device accepted the push".into()));
        }
        tracing::info!(%user, %call_id, devices = delivered, "push sent");
        Ok(())
    }
}

/// Чем кончилась отправка на одно устройство.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    Sent,
    /// Токен устройства больше не действует — его нужно забыть.
    Gone,
    /// Отвергнут наш access-токен, а не токен устройства.
    Unauthorized,
}

#[derive(Debug, Serialize)]
struct Assertion<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Debug, Deserialize)]
struct Granted {
    access_token: String,
    expires_in: u64,
}

/// Начало чужого текста для лога: ответ Google бывает на десяток строк.
fn excerpt(text: &str) -> String {
    let text = text.trim();
    match text.char_indices().nth(ERROR_EXCERPT) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_owned(),
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
