//! §8: ephemeral credentials for coturn, the `use-auth-secret` scheme.
//!
//! `TURN_SECRET` never leaves this module and never reaches the logs.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::auth::UserId;
use crate::config::Config;
use crate::proto::TurnCreds;

pub fn credentials(cfg: &Config, user: &UserId) -> TurnCreds {
    let expiry = now_unix() + cfg.turn_ttl_secs;
    let username = format!("{expiry}:{user}");
    let credential = sign(&cfg.turn_secret, &username);
    TurnCreds {
        urls: cfg.turn_urls.clone(),
        username,
        credential,
        ttl_secs: cfg.turn_ttl_secs,
    }
}

fn sign(secret: &str, username: &str) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret.as_bytes())
        .expect("hmac-sha1 accepts keys of any length");
    mac.update(username.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
