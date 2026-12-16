//! §14: the wake-up call through Firebase Cloud Messaging (HTTP v1).
//!
//! There is no ready-made "FCM token": v1 accepts only a Google OAuth token,
//! which lives for an hour. So the service account is read from `firebase.json`
//! (see [`crate::config::FcmConfig`]) and the server signs a JWT with it, trades
//! that for an access token and keeps it in memory until it expires. Neither the
//! key nor the access token ever reaches the logs.
//!
//! All HTTP here is synchronous (`ureq`, as in `justcallctl`), so every request
//! goes to the blocking pool: on a runtime worker thread, waiting for Google
//! would stall other people's calls.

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

/// The lifetime of the JWT we sign. An hour is the ceiling Google accepts.
const ASSERTION_TTL_SECS: u64 = 3600;

/// How long FCM holds a message while the phone is unreachable. A wake-up a
/// minute late calls nobody — it only lights up the screen for nothing.
const MESSAGE_TTL: &str = "45s";

/// How much of someone else's response goes into the log. Google's full error
/// text can span many lines, and the beginning is enough to make sense of it.
const ERROR_EXCERPT: usize = 300;

pub struct FcmPush {
    project_id: String,
    client_email: String,
    /// The parsed service account key. `EncodingKey` never gives its contents
    /// back and has no `Debug` — exactly what a secret needs.
    key: EncodingKey,
    users: Arc<Store>,
    agent: ureq::Agent,
    access: Mutex<Option<Cached>>,
}

#[derive(Clone)]
struct Cached {
    token: String,
    /// The moment from which the token counts as unusable (with
    /// [`OAUTH_TOKEN_SLACK`] to spare).
    expires: Instant,
}

impl FcmPush {
    /// The key is parsed here, at server start: a broken PEM has to fail the
    /// start with a clear message instead of surfacing on the first call that
    /// never happens.
    pub fn new(cfg: &FcmConfig, users: Arc<Store>) -> Result<FcmPush, PushError> {
        let key = EncodingKey::from_rsa_pem(cfg.private_key.as_bytes()).map_err(|err| {
            PushError(format!(
                "{}: private_key does not parse as an RSA private key PEM: {err}",
                cfg.source_path
            ))
        })?;

        // We handle HTTP errors ourselves: by default `ureq` turns 4xx into
        // `Error::StatusCode` and throws the body away — and the body is exactly
        // where it says the device token has gone stale.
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

    /// A valid access token. `stale` is the one just rejected: if the cache
    /// already holds a different one, somebody else refreshed it already and
    /// there is no point going to Google a second time.
    async fn access_token(&self, stale: Option<&str>) -> Result<String, PushError> {
        let mut cached = self.access.lock().await;

        if let Some(current) = cached.as_ref() {
            let usable = current.expires > Instant::now();
            let rejected = stale == Some(current.token.as_str());
            if usable && !rejected {
                return Ok(current.token.clone());
            }
        }

        // The mutex is held across the exchange on purpose: a dozen simultaneous
        // calls must not turn into a dozen requests to Google.
        let fresh = self.mint().await?;
        *cached = Some(fresh.clone());
        Ok(fresh.token)
    }

    /// Sign a JWT and trade it for an access token.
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
                // Google's response body holds none of our secrets — only a
                // description of what it disliked about the service account.
                return Err(PushError(format!(
                    "{TOKEN_URL}: HTTP {status}: {}",
                    excerpt(&text)
                )));
            }
            body.read_json::<Granted>()
                .map_err(|err| PushError(format!("cannot parse the {TOKEN_URL} response: {err}")))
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

    /// The jwt-bearer assertion: with it the server proves to Google that it is
    /// the service account. Split out for the test — no network needed here.
    fn assertion(&self, now: u64) -> Result<String, PushError> {
        let claims = Assertion {
            iss: &self.client_email,
            scope: SCOPE,
            aud: TOKEN_URL,
            iat: now,
            exp: now + ASSERTION_TTL_SECS,
        };
        encode(&Header::new(Algorithm::RS256), &claims, &self.key)
            .map_err(|err| PushError(format!("cannot sign the OAuth assertion: {err}")))
    }

    /// One message to one device.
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
        let message = payload(device, call_id, from);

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
                // The device token is stale: the app was removed, reinstalled or
                // FCM issued it a new one. Such a token only takes up space —
                // forget it.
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
            // The normal case: the subscriber chose the always-connected mode.
            tracing::debug!(%user, %call_id, "no push tokens, nothing to wake");
            return Ok(());
        }

        let mut access = self.access_token(None).await?;
        let mut delivered = 0usize;

        for device in devices {
            let mut outcome = self.deliver(&access, &device, call_id, from).await;

            // The Google token may have gone stale early (the key could have been
            // revoked and reissued). One refresh attempt is enough: a second
            // refusal means expiry is not the problem.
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
                // One failed device is no reason to drop the rest: a person may
                // well have both a phone and a tablet.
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

/// The message as it goes to FCM.
///
/// `data` only, no `notification`: an incoming call is drawn by the app itself
/// (a full-screen intent), not by the system tray. The keys are a contract with
/// `JustCallFcmService` in the Android client — a `type` it does not know is
/// silently dropped there, so the test pins them down.
fn payload(device: &str, call_id: CallId, from: &UserId) -> serde_json::Value {
    serde_json::json!({
        "message": {
            "token": device,
            "android": { "priority": "HIGH", "ttl": MESSAGE_TTL },
            "data": {
                "type": "call",
                "callId": call_id.to_string(),
                "from": from.as_str(),
            },
        }
    })
}

/// How sending to a single device ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    Sent,
    /// The device token is no longer valid — it has to be forgotten.
    Gone,
    /// Our access token was rejected, not the device token.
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

/// The head of someone else's text for the log: Google answers in ten lines.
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
