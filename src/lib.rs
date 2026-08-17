//! Сигналинг-сервер звонилки. Только сигналинг: медиа идёт мимо сервера.
//!
//! Крейт собирается как библиотека, чтобы её делили два бинарника: `justcall`
//! (сервер) и `justcallctl` (администрирование). Общее у них — хранилище
//! пользователей, правила логина и конфигурация.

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
    /// Ограничитель одновременных argon2: см. `api::hashing`.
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
