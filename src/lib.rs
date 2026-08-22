//! Signalling server for a calling app. Signalling only: media goes around it.
//!
//! The crate is built as a library so two binaries can share it: `justcall`
//! (the server) and `justcallctl` (administration). What they share is the
//! user store, the sign-in rules and the configuration.

pub mod api;
pub mod auth;
pub mod config;
pub mod errors;
pub mod proto;
pub mod push;
pub mod registry;
pub mod secrets;
pub mod store;
pub mod turn;
pub mod ws;

use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::api::AttemptLimiter;
use crate::config::{Config, PASSWORD_HASH_CONCURRENCY};
use crate::registry::Registry;
use crate::store::Store;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub users: Arc<Store>,
    pub registry: Arc<Registry>,
    pub limiter: Arc<AttemptLimiter>,
    /// Limiter for concurrent argon2 hashes: see `api::hashing`.
    pub hashing: Arc<Semaphore>,
}

impl AppState {
    pub fn new(cfg: Arc<Config>, users: Arc<Store>, registry: Arc<Registry>) -> AppState {
        AppState {
            cfg,
            users,
            registry,
            limiter: Arc::new(AttemptLimiter::new()),
            hashing: Arc::new(Semaphore::new(PASSWORD_HASH_CONCURRENCY)),
        }
    }
}
